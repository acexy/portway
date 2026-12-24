package vnet

import (
	"errors"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/vnet/internal/flowcontrol"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

const routerCleanupBatchSize = 256
const routerMaximumNodeFlows = 4096

var (
	// ErrSourceRejected indicates that a packet source does not own its virtual address.
	ErrSourceRejected = errors.New("VNet packet source rejected")
	// ErrTargetUnavailable indicates that a virtual destination is not configured.
	ErrTargetUnavailable = errors.New("VNet packet target unavailable")
	// ErrFlowRejected indicates that a packet does not belong to an authorized flow.
	ErrFlowRejected = errors.New("VNet flow rejected")
	// ErrFlowCapacity indicates that the bounded flow table is full.
	ErrFlowCapacity = flowcontrol.ErrFlowCapacity
	// ErrFlowRate indicates that a node pair exhausted its new-flow budget.
	ErrFlowRate = flowcontrol.ErrFlowRate
)

// DestinationKind identifies the owner of one routed packet.
type DestinationKind uint8

const (
	DestinationServer DestinationKind = iota + 1
	DestinationClient
)

// Destination identifies the VNet endpoint and channel selected for one packet.
type Destination struct {
	PolicyGeneration uint64
	Kind             DestinationKind
	ClientID         string
	VirtualIP        netip.Addr
	ChannelIndex     uint8
	source           *nodeGeneration
	target           *nodeGeneration
}

// Queued packets retain only the two generations they depend on. The router
// owner only revokes a generation once. A reconnect always gets a new one.
type nodeGeneration struct {
	online  bool // protected by Router.mutex
	revoked atomic.Bool
}

type endpointPolicy struct {
	clientID   string
	generation *nodeGeneration
	tcp        []config.PortRange
	udp        []config.PortRange
}

type routingPolicy struct {
	enabled        bool
	cidr           string
	serverIP       netip.Addr
	packetChannels uint8
	byIP           map[netip.Addr]endpointPolicy
	byClientID     map[string]netip.Addr
}

type flowState struct {
	activity     sync.Mutex
	serviceIP    netip.Addr
	servicePort  uint16
	protocol     uint8
	channelCount uint8
	channelIndex uint8
	cleanupIndex int
	expiresAt    time.Time
}

// Router owns the bounded authorization state for VNet packet routing.
type Router struct {
	policyGeneration    atomic.Uint64
	mutex               sync.RWMutex
	admission           flowcontrol.Admission
	capacityRejected    atomic.Uint64
	rateRejected        uint64
	policyRejected      uint64
	policy              routingPolicy
	flows               map[packetdata.Key]*flowState
	cleanupKeys         []packetdata.Key
	cleanupCursor       int
	nodeFlows           map[netip.Addr]int
	maxFlows            int
	tcpIdle             time.Duration
	udpIdle             time.Duration
	nextCleanup         time.Time
	nextCapacityCleanup time.Time
}

// NewRouter creates a router from an already validated server configuration.
func NewRouter(configuration config.VirtualNetworkConfig, maxFlows int) (*Router, error) {
	policy, err := buildRoutingPolicy(configuration)
	if err != nil {
		return nil, err
	}
	if maxFlows < 1 {
		return nil, errors.New("VNet maximum flow count must be positive")
	}
	return &Router{
		policy:    policy,
		flows:     make(map[packetdata.Key]*flowState),
		nodeFlows: make(map[netip.Addr]int),
		maxFlows:  maxFlows,
		tcpIdle:   flowcontrol.TCPFlowIdle,
		udpIdle:   flowcontrol.UDPFlowIdle,
	}, nil
}

// ApplyPolicy atomically replaces routing policy and removes flows it no longer authorizes.
func (router *Router) ApplyPolicy(configuration config.VirtualNetworkConfig) error {
	policy, err := buildRoutingPolicy(configuration)
	if err != nil {
		return err
	}
	router.mutex.Lock()
	previous := router.policy
	networkChanged := previous.cidr != policy.cidr || previous.serverIP != policy.serverIP
	if previous.enabled && policy.enabled && !networkChanged {
		for address, node := range policy.byIP {
			if prior, exists := previous.byIP[address]; exists && prior.clientID == node.clientID {
				node.generation.online = prior.generation.online
			}
		}
	}
	router.policy = policy
	router.policyGeneration.Add(1)
	for key, state := range router.flows {
		if !policy.enabled || networkChanged {
			router.removeFlowLocked(key)
			continue
		}
		firstIP, secondIP := netip.AddrFrom4(key.FirstIP), netip.AddrFrom4(key.SecondIP)
		first, firstExists := policy.byIP[firstIP]
		second, secondExists := policy.byIP[secondIP]
		if !firstExists || !secondExists ||
			first.clientID != previous.byIP[firstIP].clientID || second.clientID != previous.byIP[secondIP].clientID ||
			!policy.serviceAllowed(state.serviceIP, state.protocol, state.servicePort) {
			router.removeFlowLocked(key)
		}
	}
	router.mutex.Unlock()
	return nil
}

// ActivateClient marks the first complete pool of an authenticated session.
// A pool rebuild alone preserves the session's flow authority.
func (router *Router) ActivateClient(clientID string) {
	router.mutex.Lock()
	defer router.mutex.Unlock()
	if address, exists := router.policy.byClientID[clientID]; exists && router.policy.enabled {
		router.policy.byIP[address].generation.online = true
	}
}

// RemoveClient removes authorization state involving one disconnected client.
func (router *Router) RemoveClient(clientID string) {
	router.mutex.Lock()
	defer router.mutex.Unlock()
	clientIP, exists := router.policy.byClientID[clientID]
	if !exists {
		return
	}
	node := router.policy.byIP[clientIP]
	node.generation.revoked.Store(true)
	node.generation = &nodeGeneration{}
	router.policy.byIP[clientIP] = node
	address := clientIP.As4()
	for key := range router.flows {
		if key.FirstIP == address || key.SecondIP == address {
			router.removeFlowLocked(key)
		}
	}
}

// RouteClientPacket validates and routes one packet received from a managed client.
func (router *Router) RouteClientPacket(
	clientID string,
	packet []byte,
	now time.Time,
) (Destination, error) {
	flow, err := packetdata.ParseIPv4(packet)
	if err != nil {
		return Destination{}, err
	}
	return router.route(clientID, false, flow, now)
}

// AuthorizePeerFlow validates and records the first packet metadata of a direct flow.
// The resulting state allows the same flow to fall back through the center router.
func (router *Router) AuthorizePeerFlow(clientID string, flow packetdata.Flow, now time.Time) (Destination, error) {
	if !flow.SourceIP.Is4() || !flow.DestinationIP.Is4() ||
		flow.SourcePort == 0 || flow.DestinationPort == 0 ||
		(!flow.IsTCPStart() && !(flow.Protocol == packetdata.ProtocolUDP && flow.TCPFlags == 0)) {
		return Destination{}, packetdata.ErrInvalidPacket
	}
	return router.route(clientID, false, flow, now)
}

// RetirePeerFlow only releases an existing registration in its original
// direction. Duplicate resets must not cause a new admission or revoke a pair.
func (router *Router) RetirePeerFlow(clientID string, flow packetdata.Flow) {
	if !flow.IsTCPReset() || !flow.SourceIP.Is4() || !flow.DestinationIP.Is4() {
		return
	}
	router.mutex.Lock()
	defer router.mutex.Unlock()
	key := packetdata.MakeKey(flow)
	state := router.flows[key]
	if router.policy.owns(clientID, false, flow.SourceIP) && state != nil &&
		state.serviceIP == flow.DestinationIP && state.servicePort == flow.DestinationPort {
		router.removeFlowLocked(key)
	}
}

// RouteServerPacket validates and routes one packet read from the server TUN.
func (router *Router) RouteServerPacket(packet []byte, now time.Time) (Destination, error) {
	flow, err := packetdata.ParseIPv4(packet)
	if err != nil {
		return Destination{}, err
	}
	return router.route("", true, flow, now)
}

func (policy *routingPolicy) owns(clientID string, server bool, source netip.Addr) bool {
	if server {
		return source == policy.serverIP
	}
	owned, exists := policy.byClientID[clientID]
	return exists && owned == source
}

func (router *Router) route(clientID string, server bool, flow packetdata.Flow, now time.Time) (Destination, error) {
	key := packetdata.MakeKey(flow)
	idle := router.udpIdle
	if flow.Protocol == packetdata.ProtocolTCP {
		idle = router.tcpIdle
	}
	// Policy updates prune revoked flows under the write lock. Readers only
	// mutate the expiration of their own canonical, bidirectional flow.
	if !flow.IsTCPReset() {
		router.mutex.RLock()
		state := router.flows[key]
		// Repeated full-table misses must not queue an exclusive writer ahead
		// of established traffic between scheduled cleanup batches.
		if state == nil && now.Before(router.nextCapacityCleanup) && now.Before(router.nextCleanup) &&
			router.policy.enabled && router.policy.owns(clientID, server, flow.SourceIP) &&
			(flow.Protocol != packetdata.ProtocolTCP || flow.IsTCPStart()) &&
			router.policy.serviceAllowed(flow.DestinationIP, flow.Protocol, flow.DestinationPort) && router.atCapacity(flow) {
			router.capacityRejected.Add(1)
			router.mutex.RUnlock()
			return Destination{}, ErrFlowCapacity
		}
		if state != nil && state.permitsDirection(flow) && state.channelCount == router.policy.packetChannels &&
			now.Before(router.nextCleanup) && router.policy.owns(clientID, server, flow.SourceIP) {
			state.activity.Lock()
			current := now.Before(state.expiresAt)
			if current {
				state.extend(now.Add(idle))
			}
			state.activity.Unlock()
			if current {
				destination := router.destination(flow, state, router.policy.byIP[flow.DestinationIP])
				router.mutex.RUnlock()
				return destination, nil
			}
		}
		router.mutex.RUnlock()
	}
	router.mutex.Lock()
	defer router.mutex.Unlock()
	if !router.policy.owns(clientID, server, flow.SourceIP) {
		router.policyRejected++
		return Destination{}, ErrSourceRejected
	}
	if !router.policy.enabled || !router.policy.byIP[flow.SourceIP].generation.online {
		router.policyRejected++
		return Destination{}, ErrFlowRejected
	}
	target, exists := router.policy.byIP[flow.DestinationIP]
	if !exists || !target.generation.online || flow.DestinationIP == flow.SourceIP {
		router.policyRejected++
		return Destination{}, ErrTargetUnavailable
	}
	if router.nextCleanup.IsZero() || !now.Before(router.nextCleanup) {
		router.removeExpiredLocked(now)
		router.nextCleanup = now.Add(time.Second)
	}
	state, active := router.flows[key]
	if active && (!now.Before(state.expiresAt) ||
		!router.policy.serviceAllowed(state.serviceIP, state.protocol, state.servicePort)) {
		router.removeFlowLocked(key)
		active = false
	}
	if active && !state.permitsDirection(flow) {
		router.policyRejected++
		return Destination{}, ErrFlowRejected
	}
	if !active {
		if flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart() {
			router.policyRejected++
			return Destination{}, ErrFlowRejected
		}
		if !target.allows(flow.Protocol, flow.DestinationPort) {
			router.policyRejected++
			return Destination{}, ErrFlowRejected
		}
		if router.atCapacity(flow) {
			if !now.Before(router.nextCapacityCleanup) {
				// Spread a full rotation over one second of sustained pressure.
				batches := (len(router.flows) + routerCleanupBatchSize - 1) / routerCleanupBatchSize
				router.nextCapacityCleanup = now.Add(time.Second / time.Duration(batches))
				router.removeExpiredLocked(now)
			}
			if router.atCapacity(flow) {
				router.capacityRejected.Add(1)
				return Destination{}, ErrFlowCapacity
			}
		}
		if err := router.admission.Admit(flow, now, router.maxFlows); err != nil {
			if errors.Is(err, ErrFlowRate) {
				router.rateRejected++
			} else {
				router.capacityRejected.Add(1)
			}
			return Destination{}, err
		}
		state = &flowState{
			serviceIP:    flow.DestinationIP,
			servicePort:  flow.DestinationPort,
			protocol:     flow.Protocol,
			cleanupIndex: len(router.cleanupKeys),
		}
		router.nodeFlows[flow.SourceIP]++
		if flow.DestinationIP != flow.SourceIP {
			router.nodeFlows[flow.DestinationIP]++
		}
		router.cleanupKeys = append(router.cleanupKeys, key)
		router.flows[key] = state
	}
	state.extend(now.Add(idle))
	if state.channelCount != router.policy.packetChannels {
		channelIndex, err := packetdata.ChannelIndex(flow, router.policy.packetChannels)
		if err != nil {
			return Destination{}, err
		}
		state.channelIndex = channelIndex
		state.channelCount = router.policy.packetChannels
	}
	if flow.IsTCPReset() {
		router.removeFlowLocked(key)
	}
	return router.destination(flow, state, target), nil
}

func (router *Router) atCapacity(flow packetdata.Flow) bool {
	return len(router.flows) >= router.maxFlows ||
		router.nodeFlows[flow.SourceIP] >= routerMaximumNodeFlows ||
		router.nodeFlows[flow.DestinationIP] >= routerMaximumNodeFlows ||
		router.admission.Count(flow.SourceIP, flow.DestinationIP) >= flowcontrol.MaximumPairFlows
}

// The canonical key matches replies, but a fresh SYN belongs to the original initiator.
func (state *flowState) permitsDirection(flow packetdata.Flow) bool {
	return !flow.IsTCPStart() || state.serviceIP == flow.DestinationIP
}

func (state *flowState) extend(deadline time.Time) {
	if deadline.After(state.expiresAt) {
		state.expiresAt = deadline
	}
}

func (router *Router) destination(flow packetdata.Flow, state *flowState, target endpointPolicy) Destination {
	destination := Destination{
		VirtualIP: flow.DestinationIP, ChannelIndex: state.channelIndex,
		PolicyGeneration: router.policyGeneration.Load(),
		source:           router.policy.byIP[flow.SourceIP].generation,
		target:           target.generation,
	}
	if flow.DestinationIP == router.policy.serverIP {
		destination.Kind = DestinationServer
	} else {
		destination.Kind = DestinationClient
		destination.ClientID = target.clientID
	}
	return destination
}

// IsCurrent rejects stale policy decisions and packets involving retired nodes.
func (router *Router) IsCurrent(destination Destination) bool {
	return destination.source != nil && !destination.source.revoked.Load() &&
		destination.target != nil && !destination.target.revoked.Load() &&
		router.policyGeneration.Load() == destination.PolicyGeneration
}

func (router *Router) removeExpiredLocked(now time.Time) {
	for range min(routerCleanupBatchSize, len(router.cleanupKeys)) {
		if router.cleanupCursor >= len(router.cleanupKeys) {
			router.cleanupCursor = 0
		}
		key := router.cleanupKeys[router.cleanupCursor]
		if now.Before(router.flows[key].expiresAt) {
			router.cleanupCursor++
		} else {
			// The last key moves into this slot. Inspect it before advancing.
			router.removeFlowLocked(key)
		}
	}
}

func (router *Router) removeFlowLocked(key packetdata.Key) {
	state, exists := router.flows[key]
	if !exists {
		return
	}
	last := len(router.cleanupKeys) - 1
	if index := state.cleanupIndex; index != last {
		movedKey := router.cleanupKeys[last]
		router.cleanupKeys[index] = movedKey
		moved := router.flows[movedKey]
		moved.cleanupIndex = index
	}
	router.cleanupKeys = router.cleanupKeys[:last]
	delete(router.flows, key)
	first, second := netip.AddrFrom4(key.FirstIP), netip.AddrFrom4(key.SecondIP)
	router.admission.Release(first, second)
	for index, address := range []netip.Addr{first, second} {
		if index == 1 && address == first {
			continue
		}
		if router.nodeFlows[address] <= 1 {
			delete(router.nodeFlows, address)
		} else {
			router.nodeFlows[address]--
		}
	}
}

func buildRoutingPolicy(configuration config.VirtualNetworkConfig) (routingPolicy, error) {
	serverIP, err := netip.ParseAddr(configuration.ServerIP)
	if err != nil || !serverIP.Is4() || configuration.PacketChannels < 1 || configuration.PacketChannels > 8 {
		return routingPolicy{}, errors.New("invalid VNet routing configuration")
	}
	policy := routingPolicy{
		enabled:        configuration.Enabled,
		cidr:           configuration.CIDR,
		serverIP:       serverIP,
		packetChannels: uint8(configuration.PacketChannels),
		byIP:           make(map[netip.Addr]endpointPolicy, len(configuration.Nodes)+1),
		byClientID:     make(map[string]netip.Addr, len(configuration.Nodes)),
	}
	policy.byIP[serverIP] = newEndpointPolicy("", configuration.ServerPorts)
	for _, node := range configuration.Nodes {
		address, parseError := netip.ParseAddr(node.IP)
		if parseError != nil || !address.Is4() || node.ClientID == "" {
			return routingPolicy{}, errors.New("invalid VNet node routing configuration")
		}
		if _, duplicate := policy.byIP[address]; duplicate {
			return routingPolicy{}, errors.New("duplicate VNet node address")
		}
		if _, duplicate := policy.byClientID[node.ClientID]; duplicate {
			return routingPolicy{}, errors.New("duplicate VNet client ID")
		}
		policy.byIP[address] = newEndpointPolicy(node.ClientID, node.Ports)
		policy.byClientID[node.ClientID] = address
	}
	return policy, nil
}

func newEndpointPolicy(clientID string, ports config.VNetPortPermissions) endpointPolicy {
	return endpointPolicy{
		clientID:   clientID,
		generation: &nodeGeneration{online: clientID == ""},
		tcp:        append([]config.PortRange(nil), ports.TCP.PortRanges...),
		udp:        append([]config.PortRange(nil), ports.UDP.PortRanges...),
	}
}

func (policy routingPolicy) serviceAllowed(address netip.Addr, protocol uint8, port uint16) bool {
	target, exists := policy.byIP[address]
	return exists && target.allows(protocol, port)
}

func (policy endpointPolicy) allows(protocol uint8, port uint16) bool {
	ranges := policy.udp
	if protocol == packetdata.ProtocolTCP {
		ranges = policy.tcp
	} else if protocol != packetdata.ProtocolUDP {
		return false
	}
	index := sort.Search(len(ranges), func(index int) bool {
		return ranges[index].End >= port
	})
	return index < len(ranges) && port >= ranges[index].Start
}
