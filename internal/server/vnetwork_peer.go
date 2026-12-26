package server

import (
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/limits"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
	"github.com/acexy/portway/internal/vnet/peer"
)

const (
	vnetPeerOfferLifetime = 15 * time.Second
	vnetPeerRetryDelay    = 10 * time.Second
	vnetMaximumPeerPairs  = 4096
	vnetMaximumNodePeers  = limits.HardMaxPeersPerNode
)

type serverVNetPeerPair struct {
	generation uint64
	firstID    string
	secondID   string
	ready      map[string]bool
	expiresAt  time.Time
	retryAfter time.Time
	active     bool
}

func (runtime *serverVNetRuntime) configurePeerCoordinator(address string) {
	runtime.mutex.Lock()
	runtime.peerListenAddress = address
	runtime.mutex.Unlock()
}

func (runtime *serverVNetRuntime) startPeerCoordinator(address string) error {
	peerAddress, err := peer.PeerUDPAddress(address, false)
	if err != nil {
		return err
	}
	udpAddress, err := net.ResolveUDPAddr("udp4", peerAddress)
	if err != nil {
		return err
	}
	connection, err := net.ListenUDP("udp4", udpAddress)
	if err != nil {
		return err
	}
	runtime.mutex.Lock()
	if runtime.peerConnection != nil {
		runtime.mutex.Unlock()
		connection.Close()
		return errors.New("VNet peer coordinator is already running")
	}
	runtime.peerConnection = connection
	runtime.mutex.Unlock()
	runtime.waitGroup.Go(func() { runtime.readPeerRegistrations(connection) })
	runtime.logger.InfoWithFields("VNet P2P coordinator started", map[string]any{
		"event": "vnet_p2p_coordinator_started", "listen_address": peerAddress,
	})
	return nil
}

func (runtime *serverVNetRuntime) stopPeerCoordinator() {
	runtime.mutex.Lock()
	connection := runtime.peerConnection
	runtime.peerConnection = nil
	runtime.mutex.Unlock()
	if connection != nil {
		_ = connection.Close()
	}
}

func (runtime *serverVNetRuntime) readPeerRegistrations(connection *net.UDPConn) {
	buffer := make([]byte, peer.MaximumSignalSize+1)
	for {
		length, address, err := connection.ReadFromUDP(buffer)
		// A truncated UDP registration can return both bytes and a socket error.
		if length > peer.MaximumSignalSize {
			continue
		}
		if err != nil {
			return
		}
		data := buffer[:length]
		signal, err := peer.ParsePeerSignal(data)
		if err != nil || signal.Kind != peer.PeerSignalRegister || signal.SessionID == "" || !peer.ValidFingerprint(signal.Fingerprint) {
			continue
		}
		runtime.mutex.RLock()
		session, exists := runtime.sessions[signal.ClientID]
		runtime.mutex.RUnlock()
		if !exists || session.suspended || session.sessionID != signal.SessionID ||
			peer.VerifyPeerSignal(data, session.peerRegistrationSecret) != nil {
			continue
		}
		candidates := normalizePeerCandidates(signal.HostCandidates)
		candidates = append(candidates, protocol.VNetPeerCandidate{
			Address: address.String(), Type: protocol.VNetPeerCandidateServerReflexive,
		})
		runtime.mutex.Lock()
		// The registration secret is immutable for this assignment generation.
		current, exists := runtime.sessions[signal.ClientID]
		if !exists || current.suspended || current.sessionID != session.sessionID ||
			current.poolGeneration != session.poolGeneration || runtime.peerConnection != connection {
			runtime.mutex.Unlock()
			continue
		}
		current.peerFingerprint = signal.Fingerprint
		current.peerCandidates = candidates
		runtime.sessions[signal.ClientID] = current
		runtime.mutex.Unlock()
	}
}

func normalizePeerCandidates(values []string) []protocol.VNetPeerCandidate {
	if len(values) > peer.MaximumHostCandidates {
		values = values[:peer.MaximumHostCandidates]
	}
	result := make([]protocol.VNetPeerCandidate, 0, len(values))
	seen := make(map[string]struct{})
	for _, value := range values {
		address, err := netip.ParseAddrPort(value)
		if err != nil || !address.Addr().Is4() || address.Port() == 0 || !address.Addr().IsGlobalUnicast() {
			continue
		}
		normalized := address.String()
		if _, duplicate := seen[normalized]; duplicate {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, protocol.VNetPeerCandidate{Address: normalized, Type: protocol.VNetPeerCandidateHost})
	}
	return result
}

// Common relay traffic only needs a read lock. Recheck before publishing an
// offer so concurrent packets cannot consume the same pair quota twice.
func (runtime *serverVNetRuntime) canOfferPeerLocked(sourceID, targetID string) bool {
	if runtime.sessions[sourceID].peerFingerprint == "" || runtime.sessions[targetID].peerFingerprint == "" {
		return false
	}
	if runtime.peerPolicies[sourceID].ip == "" || runtime.peerPolicies[targetID].ip == "" {
		return false
	}
	key, _, _ := peerPairKey(sourceID, targetID)
	if pair := runtime.peerPairs[key]; pair != nil {
		return !pair.retryAfter.IsZero() && !time.Now().Before(pair.retryAfter)
	}
	return len(runtime.peerPairs) < vnetMaximumPeerPairs &&
		runtime.peerCounts[sourceID] < vnetMaximumNodePeers && runtime.peerCounts[targetID] < vnetMaximumNodePeers
}

func (runtime *serverVNetRuntime) offerPeer(sourceID string, targetID string) {
	runtime.mutex.RLock()
	eligible := runtime.canOfferPeerLocked(sourceID, targetID)
	runtime.mutex.RUnlock()
	if !eligible {
		return
	}
	pairTicket, _, err := authentication.NewTicket()
	if err != nil {
		return
	}
	runtime.mutex.Lock()
	if !runtime.canOfferPeerLocked(sourceID, targetID) ||
		!runtime.hasCurrentPoolLocked(sourceID) || !runtime.hasCurrentPoolLocked(targetID) {
		runtime.mutex.Unlock()
		return
	}
	key, firstID, secondID := peerPairKey(sourceID, targetID)
	source, target := runtime.sessions[sourceID], runtime.sessions[targetID]
	sourcePolicy, targetPolicy := runtime.peerPolicies[sourceID], runtime.peerPolicies[targetID]
	generation := runtime.peerSequence.Add(1)
	pair := &serverVNetPeerPair{
		generation: generation, firstID: firstID, secondID: secondID,
		ready: make(map[string]bool), expiresAt: time.Now().Add(vnetPeerOfferLifetime),
	}
	runtime.storePeerPairLocked(key, pair)

	expires := pair.expiresAt.UnixMilli()
	sourceOffer := protocol.VNetPeerOffer{
		PeerGeneration: generation, PeerClientID: targetID, PeerVirtualIP: targetPolicy.ip,
		PeerFingerprint: target.peerFingerprint, PairTicket: pairTicket,
		Role: protocol.VNetPeerRoleClient, Candidates: append([]protocol.VNetPeerCandidate(nil), target.peerCandidates...),
		InboundTCP: sourcePolicy.tcp, InboundUDP: sourcePolicy.udp, ExpiresAtUnixMS: expires,
	}
	targetOffer := protocol.VNetPeerOffer{
		PeerGeneration: generation, PeerClientID: sourceID, PeerVirtualIP: sourcePolicy.ip,
		PeerFingerprint: source.peerFingerprint, PairTicket: pairTicket,
		Role: protocol.VNetPeerRoleServer, Candidates: append([]protocol.VNetPeerCandidate(nil), source.peerCandidates...),
		InboundTCP: targetPolicy.tcp, InboundUDP: targetPolicy.udp, ExpiresAtUnixMS: expires,
	}
	sourceQueued := source.peerNotifier.enqueue(protocol.MessageVNetPeerOffer, sourceOffer)
	targetQueued := target.peerNotifier.enqueue(protocol.MessageVNetPeerOffer, targetOffer)
	runtime.mutex.Unlock()
	if !sourceQueued || !targetQueued {
		runtime.failPeerPair(sourceID, targetID, generation, "offer_failed")
	}
}

func (runtime *serverVNetRuntime) storePeerPairLocked(key string, pair *serverVNetPeerPair) {
	if runtime.peerPairs[key] == nil {
		runtime.peerCounts[pair.firstID]++
		runtime.peerCounts[pair.secondID]++
	}
	runtime.peerPairs[key] = pair
}

func (runtime *serverVNetRuntime) removePeerPairLocked(key string, pair *serverVNetPeerPair) {
	delete(runtime.peerPairs, key)
	for _, id := range [...]string{pair.firstID, pair.secondID} {
		if runtime.peerCounts[id] <= 1 {
			delete(runtime.peerCounts, id)
		} else {
			runtime.peerCounts[id]--
		}
	}
}

func (runtime *serverVNetRuntime) hasCurrentPoolLocked(clientID string) bool {
	session := runtime.sessions[clientID]
	pool, exists := runtime.broker.Active(clientID)
	return exists && !session.suspended && pool.MatchesSession(session.sessionID, session.poolGeneration)
}

// Offers share immutable ranges from one configuration generation. Nodes
// whose full policy cannot fit the direct-path budget stay on the relay.
type peerPolicy struct {
	ip       string
	tcp, udp []protocol.VNetPeerPortRange
}

func indexPeerPolicies(configuration config.VirtualNetworkConfig) map[string]peerPolicy {
	policies := make(map[string]peerPolicy, len(configuration.Nodes))
	for _, node := range configuration.Nodes {
		tcp, udp := node.Ports.TCP.PortRanges, node.Ports.UDP.PortRanges
		if len(tcp) > protocol.VNetMaximumPeerPortRanges || len(udp) > protocol.VNetMaximumPeerPortRanges {
			continue
		}
		policies[node.ClientID] = peerPolicy{ip: node.IP, tcp: peerPortRanges(tcp), udp: peerPortRanges(udp)}
	}
	return policies
}

func peerPortRanges(ranges []config.PortRange) []protocol.VNetPeerPortRange {
	result := make([]protocol.VNetPeerPortRange, len(ranges))
	for index, portRange := range ranges {
		result[index] = protocol.VNetPeerPortRange(portRange)
	}
	return result
}

func (runtime *serverVNetRuntime) peerStatus(clientID string, sessionID string, status protocol.VNetPeerStatus) error {
	key, _, _ := peerPairKey(clientID, status.PeerClientID)
	runtime.mutex.Lock()
	session, exists := runtime.sessions[clientID]
	pair := runtime.peerPairs[key]
	if !exists || session.sessionID != sessionID || pair == nil || pair.generation != status.PeerGeneration {
		runtime.mutex.Unlock()
		return nil
	}
	switch status.State {
	case protocol.VNetPeerStateFailed, protocol.VNetPeerStateClosed:
		runtime.mutex.Unlock()
		runtime.failPeerPair(clientID, status.PeerClientID, status.PeerGeneration, "peer_unavailable")
		return nil
	case protocol.VNetPeerStateReady:
	default:
		runtime.mutex.Unlock()
		return errors.New("invalid VNet peer status")
	}
	if !pair.retryAfter.IsZero() {
		runtime.mutex.Unlock()
		return nil
	}
	if !pair.expiresAt.IsZero() && !time.Now().Before(pair.expiresAt) && !pair.active {
		runtime.failPeerPairLocked(pair, "offer_expired", time.Now())
		runtime.mutex.Unlock()
		return nil
	}
	pair.ready[clientID] = true
	ready := pair.ready[pair.firstID] && pair.ready[pair.secondID]
	activate := ready && !pair.active
	if activate {
		pair.active = true
	}
	first := runtime.sessions[pair.firstID]
	second := runtime.sessions[pair.secondID]
	if activate {
		firstQueued := first.peerNotifier.enqueue(protocol.MessageVNetPeerActivate, protocol.VNetPeerActivate{
			PeerGeneration: pair.generation, PeerClientID: pair.secondID,
		})
		secondQueued := second.peerNotifier.enqueue(protocol.MessageVNetPeerActivate, protocol.VNetPeerActivate{
			PeerGeneration: pair.generation, PeerClientID: pair.firstID,
		})
		runtime.mutex.Unlock()
		if !firstQueued || !secondQueued {
			runtime.failPeerPair(pair.firstID, pair.secondID, pair.generation, "activation_failed")
		}
		return nil
	}
	runtime.mutex.Unlock()
	return nil
}

func (runtime *serverVNetRuntime) updatePeerFlow(
	clientID string,
	sessionID string,
	request protocol.VNetPeerFlow,
) error {
	key, _, _ := peerPairKey(clientID, request.PeerClientID)
	runtime.mutex.RLock()
	session, exists := runtime.sessions[clientID]
	pair := runtime.peerPairs[key]
	if !exists || session.sessionID != sessionID || pair == nil || !pair.active ||
		pair.generation != request.PeerGeneration {
		runtime.mutex.RUnlock()
		return nil
	}
	defer runtime.mutex.RUnlock()
	sourceIP, sourceError := netip.ParseAddr(request.SourceIP)
	destinationIP, destinationError := netip.ParseAddr(request.DestinationIP)
	if sourceError != nil || destinationError != nil {
		return packetdata.ErrInvalidPacket
	}
	if runtime.peerPolicies[request.PeerClientID].ip != request.DestinationIP {
		return vnet.ErrTargetUnavailable
	}
	flow := packetdata.Flow{
		Protocol: request.Protocol, SourceIP: sourceIP, SourcePort: request.SourcePort,
		DestinationIP: destinationIP, DestinationPort: request.DestinationPort,
		TCPFlags: request.TCPFlags,
	}
	if flow.IsTCPReset() {
		runtime.router.RetirePeerFlow(clientID, flow)
		return nil
	}
	destination, err := runtime.router.AuthorizePeerFlow(clientID, flow, time.Now())
	if err != nil {
		return err
	}
	if destination.Kind != vnet.DestinationClient || destination.ClientID != request.PeerClientID {
		return vnet.ErrTargetUnavailable
	}
	return nil
}

func (runtime *serverVNetRuntime) failPeerPair(firstID, secondID string, generation uint64, reason string) {
	key, _, _ := peerPairKey(firstID, secondID)
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	pair := runtime.peerPairs[key]
	if pair == nil || pair.generation != generation || !pair.retryAfter.IsZero() {
		return
	}
	runtime.failPeerPairLocked(pair, reason, time.Now())
}

func (runtime *serverVNetRuntime) failPeerPairLocked(pair *serverVNetPeerPair, reason string, now time.Time) {
	pair.ready = make(map[string]bool)
	pair.active = false
	pair.retryAfter = now.Add(vnetPeerRetryDelay)
	runtime.notifyPeerRevocationLocked(pair, reason)
}

func (runtime *serverVNetRuntime) notifyPeerRevocationLocked(pair *serverVNetPeerPair, reason string) {
	for _, ids := range [][2]string{{pair.firstID, pair.secondID}, {pair.secondID, pair.firstID}} {
		if session, exists := runtime.sessions[ids[0]]; exists {
			session.peerNotifier.enqueue(protocol.MessageVNetPeerRevoke, protocol.VNetPeerRevoke{
				PeerGeneration: pair.generation, PeerClientID: ids[1], Reason: reason,
			})
		}
	}
}

func (runtime *serverVNetRuntime) revokePeersLocked(clientID, reason string) {
	pairs := make([]*serverVNetPeerPair, 0)
	for key, pair := range runtime.peerPairs {
		if clientID == "" || pair.firstID == clientID || pair.secondID == clientID {
			pair.active = false
			runtime.removePeerPairLocked(key, pair)
			pairs = append(pairs, pair)
		}
	}
	// The complete authority barrier precedes every outbound notice.
	for _, pair := range pairs {
		runtime.notifyPeerRevocationLocked(pair, reason)
	}
}

func (runtime *serverVNetRuntime) expirePeerPairs(now time.Time) {
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	for key, pair := range runtime.peerPairs {
		if !pair.retryAfter.IsZero() {
			if !now.Before(pair.retryAfter) {
				runtime.removePeerPairLocked(key, pair)
			}
		} else if !pair.active && !pair.expiresAt.IsZero() && !now.Before(pair.expiresAt) {
			runtime.failPeerPairLocked(pair, "offer_expired", now)
		}
	}
}

func (runtime *serverVNetRuntime) maintainPeers() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	nextReport := time.Now().Add(30 * time.Second)
	for {
		select {
		case <-runtime.context.Done():
			return
		case now := <-ticker.C:
			runtime.expirePeerPairs(now)
			if !now.Before(nextReport) {
				runtime.reportVNetStatistics()
				nextReport = now.Add(30 * time.Second)
			}
		}
	}
}

func peerPairKey(left string, right string) (string, string, string) {
	if right < left {
		left, right = right, left
	}
	return left + "\x00" + right, left, right
}
