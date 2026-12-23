package peer

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet/internal/flowcontrol"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

// MarkRelay pins a flow to the center path before a direct path is ready.
func (endpoint *PeerEndpoint) MarkRelay(flow packetdata.Flow, now time.Time) {
	key, ok := peerFlowKey(flow)
	if !ok {
		return
	}
	endpoint.mutex.Lock()
	if flow.IsTCPReset() {
		endpoint.removeFlowLocked(key)
	} else if route, exists := endpoint.flowLocked(key, now); exists {
		route.expiresAt = peerFlowExpiry(flow, now)
		endpoint.flows.Set(key, route)
	} else if endpoint.flows.Len() < peerMaximumTrackedFlows {
		endpoint.flows.Set(key, peerFlowRoute{expiresAt: peerFlowExpiry(flow, now)})
	}
	endpoint.mutex.Unlock()
}

// Send sends a packet directly when its flow is assigned to an active peer path.
func (endpoint *PeerEndpoint) Send(flow packetdata.Flow, packet []byte, now time.Time) (bool, error) {
	key, ok := peerFlowKey(flow)
	if !ok || len(packet) == 0 || len(packet) > int(endpoint.mtu) {
		return false, nil
	}
	endpoint.mutex.Lock()
	route, exists := endpoint.flowLocked(key, now)
	state := endpoint.activeByIP[flow.DestinationIP]
	if exists && !route.direct {
		if flow.IsTCPReset() {
			endpoint.removeFlowLocked(key)
			endpoint.mutex.Unlock()
			return false, nil
		}
		route.expiresAt = peerFlowExpiry(flow, now)
		endpoint.flows.Set(key, route)
		endpoint.mutex.Unlock()
		return false, nil
	}
	if state == nil || !state.active || state.connection == nil {
		endpoint.mutex.Unlock()
		return false, nil
	}
	if !exists {
		if endpoint.flows.Len() >= peerMaximumTrackedFlows {
			endpoint.capacityRejected++
			endpoint.mutex.Unlock()
			return true, nil
		}
		if flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart() {
			endpoint.mutex.Unlock()
			return false, nil
		}
		if !endpoint.admitFlowLocked(flow, now) {
			endpoint.mutex.Unlock()
			return true, nil
		}
		endpoint.nextFlow++
		route = peerFlowRoute{instance: endpoint.nextFlow, direct: true, generation: state.offer.PeerGeneration, opener: flow, expiresAt: peerFlowExpiry(flow, now)}
		endpoint.flows.Set(key, route)
	}
	if !route.direct || route.generation != state.offer.PeerGeneration {
		endpoint.mutex.Unlock()
		return false, nil
	}
	if err := endpoint.updateFlowLocked(state, key, &route, now, flow.IsTCPReset()); err != nil {
		endpoint.mutex.Unlock()
		endpoint.failPath(state, "flow_registration_failed")
		return false, err
	}
	if current, present := endpoint.flowLocked(key, now); present {
		if current.instance != route.instance {
			endpoint.mutex.Unlock()
			return true, nil
		}
		if !current.direct || current.generation != route.generation {
			endpoint.mutex.Unlock()
			return false, nil
		}
	} else {
		endpoint.mutex.Unlock()
		return true, nil
	}
	route.expiresAt = peerFlowExpiry(flow, now)
	endpoint.flows.Set(key, route)
	connection := state.connection
	generation := state.offer.PeerGeneration
	if flow.IsTCPReset() {
		endpoint.removeFlowLocked(key)
	}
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
	defer endpoint.mutex.Unlock()
	if endpoint.offers[state.offer.PeerGeneration] != state || !state.active {
		return false
	}
	route, exists := endpoint.flowLocked(key, now)
	if !exists {
		if endpoint.flows.Len() >= peerMaximumTrackedFlows {
			endpoint.capacityRejected++
			return false
		}
		if (flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart()) ||
			!peerPortAllowed(state.offer, flow.Protocol, flow.DestinationPort) {
			return false
		}
		if !endpoint.admitFlowLocked(flow, now) {
			return false
		}
		route = peerFlowRoute{direct: true, generation: state.offer.PeerGeneration, expiresAt: peerFlowExpiry(flow, now)}
		endpoint.flows.Set(key, route)
	}
	if !route.direct || route.generation != state.offer.PeerGeneration {
		return false
	}
	if endpoint.updateFlowLocked(state, key, &route, now, flow.IsTCPReset()) != nil {
		return false
	}
	if current, present := endpoint.flows.Get(key); !present || !current.direct || current.instance != route.instance || current.generation != route.generation {
		return false
	}
	route.expiresAt = peerFlowExpiry(flow, now)
	endpoint.flows.Set(key, route)
	if flow.IsTCPReset() {
		endpoint.removeFlowLocked(key)
	}
	return true
}

func peerPortAllowed(offer protocol.VNetPeerOffer, networkProtocol uint8, port uint16) bool {
	ranges := offer.InboundUDP
	if networkProtocol == packetdata.ProtocolTCP {
		ranges = offer.InboundTCP
	}
	return coll.SliceContainsBy(ranges, func(portRange protocol.VNetPeerPortRange) bool {
		return port >= portRange.Start && port <= portRange.End
	})
}

func peerFlowKey(flow packetdata.Flow) ([13]byte, bool) {
	if !flow.SourceIP.Is4() || !flow.DestinationIP.Is4() ||
		(flow.Protocol != packetdata.ProtocolTCP && flow.Protocol != packetdata.ProtocolUDP) {
		return [13]byte{}, false
	}
	canonical := packetdata.MakeKey(flow)
	firstIP, firstPort := netip.AddrFrom4(canonical.FirstIP), canonical.FirstPort
	secondIP, secondPort := netip.AddrFrom4(canonical.SecondIP), canonical.SecondPort
	key := [13]byte{flow.Protocol}
	first, second := firstIP.As4(), secondIP.As4()
	copy(key[1:5], first[:])
	binary.BigEndian.PutUint16(key[5:7], firstPort)
	copy(key[7:11], second[:])
	binary.BigEndian.PutUint16(key[11:13], secondPort)
	return key, true
}

func peerFlowExpiry(flow packetdata.Flow, now time.Time) time.Time {
	if flow.Protocol == packetdata.ProtocolUDP {
		return now.Add(peerUDPFlowIdle)
	}
	return now.Add(peerTCPFlowIdle)
}

func (endpoint *PeerEndpoint) flowLocked(key [13]byte, now time.Time) (peerFlowRoute, bool) {
	route, exists := endpoint.flows.Get(key)
	if exists && !now.Before(route.expiresAt) {
		endpoint.removeFlowLocked(key)
		return peerFlowRoute{}, false
	}
	return route, exists
}

func (endpoint *PeerEndpoint) updateFlowLocked(state *peerOfferState, key [13]byte, route *peerFlowRoute, now time.Time, reset bool) error {
	if route.opener.SourceIP != endpoint.virtualIP || (!reset && now.Before(route.renewAt)) || endpoint.openFlow == nil {
		return nil
	}
	// Keep one ordered stream of registrations and resets per pair. Never wait
	// for the writer while holding the endpoint lock needed by revocation.
	endpoint.mutex.Unlock()
	state.flowWrites.Lock()
	defer state.flowWrites.Unlock()
	endpoint.mutex.Lock()
	current, exists := endpoint.flows.Get(key)
	if !exists || !current.direct || current.instance != route.instance ||
		endpoint.offers[state.offer.PeerGeneration] != state || !state.active {
		return nil
	}
	*route = current
	if endpoint.openFlow == nil || (!reset && now.Before(route.renewAt)) {
		return nil
	}
	metadata := route.opener
	if reset {
		metadata.TCPFlags = packetdata.TCPResetFlag
	}
	opener := endpoint.openFlow
	endpoint.mutex.Unlock()
	err := opener(state.offer.PeerGeneration, state.offer.PeerClientID, metadata)
	endpoint.mutex.Lock()
	if err != nil {
		return err
	}
	if endpoint.offers[state.offer.PeerGeneration] != state || !state.active {
		return net.ErrClosed
	}
	route.renewAt = now.Add(peerFlowRenewInterval)
	return nil
}

func (endpoint *PeerEndpoint) expireFlowsAt(now time.Time) {
	endpoint.flows.Sweep(&endpoint.mutex, now, func(key [13]byte, route peerFlowRoute) {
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

func (endpoint *PeerEndpoint) removeFlowLocked(key [13]byte) {
	if route, exists := endpoint.flows.Get(key); exists && route.direct {
		endpoint.admission.Release(netip.AddrFrom4([4]byte(key[1:5])), netip.AddrFrom4([4]byte(key[7:11])))
	}
	endpoint.flows.Delete(key)
}
