package peer

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sort"
	"time"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet/internal/flowcontrol"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

// MarkRelay reports whether an incoming relay packet may be delivered locally.
// A new flow needs a path record before its first packet can reach either side.
func (endpoint *PeerEndpoint) MarkRelay(flow packetdata.Flow, now time.Time) bool {
	key, ok := peerFlowKey(flow)
	if !ok {
		return false
	}
	endpoint.mutex.Lock()
	defer endpoint.mutex.Unlock()
	route, exists := endpoint.flowLocked(key, now)
	return endpoint.markRelayLocked(key, flow, route, exists, now)
}

func (endpoint *PeerEndpoint) markRelayLocked(key packetdata.Key, flow packetdata.Flow, route peerFlowRoute, exists bool, now time.Time) bool {
	if endpoint.closed {
		return false
	}
	if !exists && flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart() {
		// The center may still own a TCP flow after local state expired.
		return true
	}
	if !exists && endpoint.flows.Len() >= peerMaximumTrackedFlows {
		endpoint.capacityRejected++
		return false
	}
	endpoint.recordActivityLocked(key, route, flow, now)
	return true
}

// Send pins the first relay packet before unlocking. A true result means
// the caller must not replay the packet over the relay.
func (endpoint *PeerEndpoint) Send(flow packetdata.Flow, packet []byte, now time.Time) (bool, error) {
	key, ok := peerFlowKey(flow)
	if !ok || len(packet) == 0 || len(packet) > int(endpoint.mtu) {
		return false, nil
	}
	endpoint.mutex.Lock()
	route, exists := endpoint.flowLocked(key, now)
	state := endpoint.activeByIP[flow.DestinationIP]
	if (exists && !route.direct) || state == nil || !state.active || state.connection == nil {
		allowed := endpoint.markRelayLocked(key, flow, route, exists, now)
		endpoint.mutex.Unlock()
		return !allowed, nil
	}
	if !exists {
		if flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart() {
			endpoint.mutex.Unlock()
			return false, nil
		}
		route, ok = endpoint.startDirectFlowLocked(key, flow, state.offer.PeerGeneration, now)
		if !ok {
			endpoint.mutex.Unlock()
			return true, nil
		}
	}
	if route.generation != state.offer.PeerGeneration {
		endpoint.mutex.Unlock()
		return false, nil
	}
	if flow.IsTCPStart() && route.opener.SourceIP != flow.SourceIP {
		endpoint.mutex.Unlock()
		return true, nil
	}
	current, present, err := endpoint.updateFlowLocked(state, key, route, now, flow.IsTCPReset())
	if err != nil {
		endpoint.mutex.Unlock()
		endpoint.failPath(state, "flow_registration_failed")
		return false, err
	}
	if !present {
		endpoint.mutex.Unlock()
		return true, nil
	}
	if !current.direct || current.generation != route.generation {
		endpoint.mutex.Unlock()
		return false, nil
	}
	connection := state.connection
	generation := state.offer.PeerGeneration
	endpoint.recordActivityLocked(key, current, flow, now)
	endpoint.mutex.Unlock()
	frame := make([]byte, peerDatagramHeaderSize+len(packet))
	frame[0] = peerDatagramVersion
	binary.BigEndian.PutUint64(frame[2:10], generation)
	binary.BigEndian.PutUint16(frame[10:12], uint16(len(packet)))
	copy(frame[12:], packet)
	if err := connection.SendDatagram(frame); err != nil {
		endpoint.failPath(state, "datagram_send_failed")
		return true, err
	}
	return true, nil
}

func (endpoint *PeerEndpoint) authorizeInbound(state *peerOfferState, flow packetdata.Flow, now time.Time) bool {
	key, ok := peerFlowKey(flow)
	if !ok {
		return false
	}
	endpoint.mutex.Lock()
	var registrationError error
	defer func() {
		endpoint.mutex.Unlock()
		if registrationError != nil {
			endpoint.failPath(state, "flow_registration_failed")
		}
	}()
	if endpoint.offers[state.offer.PeerGeneration] != state || !state.active {
		return false
	}
	route, exists := endpoint.flowLocked(key, now)
	if !exists {
		if (flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart()) ||
			!peerPortAllowed(state.offer, flow.Protocol, flow.DestinationPort) {
			return false
		}
		route, ok = endpoint.startDirectFlowLocked(key, flow, state.offer.PeerGeneration, now)
		if !ok {
			return false
		}
	}
	if !route.direct || route.generation != state.offer.PeerGeneration ||
		(flow.IsTCPStart() && route.opener.SourceIP != flow.SourceIP) {
		return false
	}
	current, present, registrationError := endpoint.updateFlowLocked(state, key, route, now, flow.IsTCPReset())
	if registrationError != nil || !present || !current.direct || current.generation != route.generation {
		return false
	}
	endpoint.recordActivityLocked(key, current, flow, now)
	return true
}

func (endpoint *PeerEndpoint) startDirectFlowLocked(key packetdata.Key, flow packetdata.Flow, generation uint64, now time.Time) (peerFlowRoute, bool) {
	if endpoint.flows.Len() >= peerMaximumTrackedFlows {
		endpoint.capacityRejected++
		return peerFlowRoute{}, false
	}
	if !endpoint.admitFlowLocked(flow, now) {
		return peerFlowRoute{}, false
	}
	endpoint.nextFlow++
	route := peerFlowRoute{
		instance: endpoint.nextFlow, direct: true, generation: generation,
		opener: flow, expiresAt: peerFlowExpiry(flow, now),
	}
	endpoint.flows.Set(key, route)
	return route, true
}

func (endpoint *PeerEndpoint) recordActivityLocked(key packetdata.Key, route peerFlowRoute, flow packetdata.Flow, now time.Time) {
	if flow.IsTCPReset() {
		endpoint.removeFlowLocked(key)
		return
	}
	route.extend(flow, now)
	endpoint.flows.Set(key, route)
}

func (route *peerFlowRoute) extend(flow packetdata.Flow, now time.Time) {
	if expires := peerFlowExpiry(flow, now); expires.After(route.expiresAt) {
		route.expiresAt = expires
	}
}

func validPeerPorts(ranges []protocol.VNetPeerPortRange) bool {
	if len(ranges) > protocol.VNetMaximumPeerPortRanges {
		return false
	}
	var previousEnd uint16
	for _, interval := range ranges {
		if interval.Start <= previousEnd || interval.End < interval.Start {
			return false
		}
		previousEnd = interval.End
	}
	return true
}

func peerPortAllowed(offer protocol.VNetPeerOffer, networkProtocol uint8, port uint16) bool {
	ranges := offer.InboundUDP
	if networkProtocol == packetdata.ProtocolTCP {
		ranges = offer.InboundTCP
	}
	index := sort.Search(len(ranges), func(i int) bool { return ranges[i].End >= port })
	return index < len(ranges) && port >= ranges[index].Start
}

func peerFlowKey(flow packetdata.Flow) (packetdata.Key, bool) {
	if !flow.SourceIP.Is4() || !flow.DestinationIP.Is4() ||
		(flow.Protocol != packetdata.ProtocolTCP && flow.Protocol != packetdata.ProtocolUDP) {
		return packetdata.Key{}, false
	}
	return packetdata.MakeKey(flow), true
}

func peerFlowExpiry(flow packetdata.Flow, now time.Time) time.Time {
	if flow.Protocol == packetdata.ProtocolUDP {
		return now.Add(peerUDPFlowIdle)
	}
	return now.Add(peerTCPFlowIdle)
}

func (endpoint *PeerEndpoint) flowLocked(key packetdata.Key, now time.Time) (peerFlowRoute, bool) {
	route, exists := endpoint.flows.Get(key)
	if exists && !now.Before(route.expiresAt) {
		endpoint.removeFlowLocked(key)
		return peerFlowRoute{}, false
	}
	return route, exists
}

// updateFlowLocked returns the current instance after any unlocked control I/O.
// An absent instance must not be revived or sent using a replacement route.
func (endpoint *PeerEndpoint) updateFlowLocked(
	state *peerOfferState, key packetdata.Key, route peerFlowRoute, now time.Time, reset bool,
) (peerFlowRoute, bool, error) {
	if route.opener.SourceIP != endpoint.virtualIP || (!reset && now.Before(route.renewAt)) || endpoint.openFlow == nil {
		return route, true, nil
	}
	// Never wait for the pair writer while holding the revocation lock.
	endpoint.mutex.Unlock()
	state.flowWrites.Lock()
	defer state.flowWrites.Unlock()
	endpoint.mutex.Lock()
	current, exists := endpoint.flows.Get(key)
	if !exists || current.instance != route.instance {
		return peerFlowRoute{}, false, nil
	}
	if !current.direct || endpoint.offers[state.offer.PeerGeneration] != state || !state.active ||
		endpoint.openFlow == nil || (!reset && now.Before(current.renewAt)) {
		return current, true, nil
	}
	metadata := current.opener
	if reset {
		metadata.TCPFlags = packetdata.TCPResetFlag
	}
	opener := endpoint.openFlow
	endpoint.mutex.Unlock()
	err := opener(state.offer.PeerGeneration, state.offer.PeerClientID, metadata)
	endpoint.mutex.Lock()
	current, exists = endpoint.flows.Get(key)
	if !exists || current.instance != route.instance {
		return peerFlowRoute{}, false, nil
	}
	if err == nil && current.direct {
		current.renewAt = now.Add(peerFlowRenewInterval)
	}
	return current, true, err
}

func (endpoint *PeerEndpoint) expireFlowsAt(now time.Time) {
	endpoint.flows.Sweep(&endpoint.mutex, now, func(key packetdata.Key, route peerFlowRoute) {
		if !now.Before(route.expiresAt) {
			endpoint.removeFlowLocked(key)
		}
	})
}

func (endpoint *PeerEndpoint) expireFlows() {
	flowcontrol.RunSweep(endpoint.context, endpoint.expireFlowsAt)
}

func (endpoint *PeerEndpoint) admitFlowLocked(flow packetdata.Flow, now time.Time) bool {
	err := endpoint.admission.Admit(flow, now, peerMaximumTrackedFlows)
	if errors.Is(err, flowcontrol.ErrFlowRate) {
		endpoint.rateRejected++
	} else if err != nil {
		endpoint.capacityRejected++
	}
	return err == nil
}

func (endpoint *PeerEndpoint) removeFlowLocked(key packetdata.Key) {
	if route, exists := endpoint.flows.Get(key); exists && route.direct {
		endpoint.admission.Release(netip.AddrFrom4(key.FirstIP), netip.AddrFrom4(key.SecondIP))
	}
	endpoint.flows.Delete(key)
}
