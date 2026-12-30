package peer

import (
	"context"
	"encoding/base64"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/limits"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet"
	"github.com/acexy/portway/internal/vnet/internal/testpacket"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func TestPeerLANHandshakeFailureTriesPublicCandidate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	secret := make([]byte, 32)
	ticket := base64.RawURLEncoding.EncodeToString(secret)
	blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 4096)
		for {
			count, address, err := blackhole.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			signal, err := ParsePeerSignal(buffer[:count])
			if err != nil || signal.Kind != PeerSignalProbe {
				continue
			}
			ack, _ := EncodePeerSignal(PeerSignal{Kind: PeerSignalProbeAck, ClientID: "client-b",
				PeerClientID: "client-a", PeerGeneration: 1}, secret)
			_, _ = blackhole.WriteToUDP(ack, address)
		}
	}()
	defer func() { _ = blackhole.Close(); <-done }()
	ready := make(chan protocol.VNetPeerStatus, 8)
	report := func(status protocol.VNetPeerStatus) error { ready <- status; return nil }
	first, err := NewPeerEndpoint(ctx, "127.0.0.1:0", "client-a", "session-a", "172.20.0.2", 1150, report, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := NewPeerEndpoint(ctx, "127.0.0.1:0", "client-b", "session-b", "172.20.0.3", 1150, report, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	expires := time.Now().Add(13 * time.Second).UnixMilli()
	if err := second.ApplyOffer(protocol.VNetPeerOffer{PeerGeneration: 1, PeerClientID: "client-a",
		PeerVirtualIP: "172.20.0.2", PeerFingerprint: first.Fingerprint(), PairTicket: ticket,
		Role: protocol.VNetPeerRoleServer, ExpiresAtUnixMS: expires,
		Candidates: []protocol.VNetPeerCandidate{{Type: "host", Address: first.connection.LocalAddr().String()}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.ApplyOffer(protocol.VNetPeerOffer{PeerGeneration: 1, PeerClientID: "client-b",
		PeerVirtualIP: "172.20.0.3", PeerFingerprint: second.Fingerprint(), PairTicket: ticket,
		Role: protocol.VNetPeerRoleClient, ExpiresAtUnixMS: expires,
		Candidates: []protocol.VNetPeerCandidate{
			{Type: "host", Address: blackhole.LocalAddr().String()},
			{Type: "server_reflexive", Address: second.connection.LocalAddr().String()},
		},
	}); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		select {
		case status := <-ready:
			if status.State != protocol.VNetPeerStateReady {
				t.Fatalf("public fallback failed: %s", status.Code)
			}
		case <-ctx.Done():
			t.Fatal("LAN handshake failure suppressed the public candidate")
		}
	}
}

func TestPeerCloseReleasesUDPSocket(t *testing.T) {
	endpoint, err := NewPeerEndpoint(context.Background(), "127.0.0.1:0", "client-a", "session-a", "172.20.0.2", 1150, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	address := endpoint.connection.LocalAddr().(*net.UDPAddr)
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Close(); err != nil {
		t.Fatal(err)
	}
	replacement, err := net.ListenUDP("udp4", address)
	if err != nil {
		t.Fatalf("closed endpoint retained its UDP port: %v", err)
	}
	_ = replacement.Close()
}

func TestPeerRevokePreservesRelayFlowAndRejectsOldGeneration(t *testing.T) {
	now := time.Unix(100, 0)
	flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), SourcePort: 50000, DestinationPort: 8080}
	key, _ := peerFlowKey(flow)
	state := &peerOfferState{active: true, offer: protocol.VNetPeerOffer{
		PeerGeneration: 1, PeerClientID: "client-a", PeerVirtualIP: flow.SourceIP.String(),
	}}
	endpoint := &PeerEndpoint{offers: map[uint64]*peerOfferState{1: state},
		activeByIP: map[netip.Addr]*peerOfferState{flow.SourceIP: state},
	}
	endpoint.flows.Set(key, peerFlowRoute{direct: true, generation: 1, expiresAt: now.Add(time.Minute)})
	endpoint.Revoke(protocol.VNetPeerRevoke{PeerGeneration: 1, PeerClientID: "other"})
	if !state.active {
		t.Fatal("unrelated revocation disabled the peer")
	}
	endpoint.Revoke(protocol.VNetPeerRevoke{PeerGeneration: 1, PeerClientID: "client-a"})
	if route, _ := endpoint.flows.Get(key); route.direct || route.generation != 0 || state.active {
		t.Fatal("revocation did not atomically return the flow to relay")
	}
	if endpoint.authorizeInbound(state, flow, now) {
		t.Fatal("revoked generation accepted another packet")
	}
}

func TestDirectActivityRenewsCenterAuthorizationForLongLivedFlow(t *testing.T) {
	router, err := vnet.NewRouter(testVNetConfiguration(), 16)
	if err != nil {
		t.Fatal(err)
	}
	router.ActivateClient("client-a")
	router.ActivateClient("client-b")
	now := time.Unix(100, 0)
	opener := packetdata.Flow{Protocol: packetdata.ProtocolTCP, SourceIP: netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), SourcePort: 50000, DestinationPort: 8080, TCPFlags: 2}
	if _, err := router.AuthorizePeerFlow("client-a", opener, now); err != nil {
		t.Fatal(err)
	}
	key, _ := peerFlowKey(opener)
	state := &peerOfferState{active: true, offer: protocol.VNetPeerOffer{PeerGeneration: 1, PeerClientID: "client-b"}}
	endpoint := &PeerEndpoint{virtualIP: opener.SourceIP, offers: map[uint64]*peerOfferState{1: state}}
	endpoint.flows.Set(key, peerFlowRoute{direct: true, generation: 1, opener: opener, expiresAt: now.Add(peerTCPFlowIdle)})
	renewals := 0
	endpoint.SetFlowOpener(func(generation uint64, peerID string, flow packetdata.Flow) error {
		if generation != 1 || peerID != "client-b" || flow != opener {
			t.Fatal("renewal changed the original authorization direction")
		}
		renewals++
		_, err := router.AuthorizePeerFlow("client-a", flow, now)
		return err
	})
	reply := opener
	reply.SourceIP, reply.DestinationIP = opener.DestinationIP, opener.SourceIP
	reply.SourcePort, reply.DestinationPort = opener.DestinationPort, opener.SourcePort
	if endpoint.authorizeInbound(state, reply, now) || renewals != 0 {
		t.Fatal("reverse SYN reused the original direct flow")
	}
	reply.TCPFlags = 0x10
	for index := 0; index < 61; index++ {
		now = now.Add(10 * time.Second)
		if !endpoint.authorizeInbound(state, reply, now) {
			t.Fatal("active incoming direct flow was rejected")
		}
	}
	if renewals != 31 {
		t.Fatalf("renewal frequency is not bounded: %d", renewals)
	}
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	packet[33] = 0x10
	if _, err := router.RouteClientPacket("client-b", packet, now); err != nil {
		t.Fatalf("long-lived direct flow could not fall back: %v", err)
	}
	configuration := testVNetConfiguration()
	configuration.Nodes[1].Ports.TCP = nil
	if err := router.ApplyPolicy(configuration); err != nil {
		t.Fatal(err)
	}
	now = now.Add(peerFlowRenewInterval)
	if endpoint.authorizeInbound(state, reply, now) {
		t.Fatal("renewal bypassed tightened center policy")
	}
}

func TestLatePeerRenewalCannotAuthorizeReplacementFlow(t *testing.T) {
	now := time.Unix(100, 0)
	flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), SourcePort: 50000, DestinationPort: 53}
	key := packetdata.MakeKey(flow)
	state := &peerOfferState{active: true, offer: protocol.VNetPeerOffer{PeerGeneration: 1}}
	endpoint := &PeerEndpoint{virtualIP: flow.SourceIP, offers: map[uint64]*peerOfferState{1: state}}
	original := peerFlowRoute{instance: 1, direct: true, generation: 1, opener: flow, expiresAt: now.Add(peerUDPFlowIdle)}
	endpoint.flows.Set(key, original)
	replacement := original
	replacement.instance++
	endpoint.SetFlowOpener(func(uint64, string, packetdata.Flow) error {
		// Simulate tuple reuse during the unlocked control write.
		endpoint.mutex.Lock()
		endpoint.flows.Set(key, replacement)
		endpoint.mutex.Unlock()
		return nil
	})
	reply := packetdata.Flow{Protocol: flow.Protocol, SourceIP: flow.DestinationIP, SourcePort: flow.DestinationPort,
		DestinationIP: flow.SourceIP, DestinationPort: flow.SourcePort}
	if endpoint.authorizeInbound(state, reply, now) {
		t.Fatal("accepted an old packet against the replacement flow")
	}
	if current, ok := endpoint.flows.Get(key); !ok || current != replacement {
		t.Fatal("late renewal changed the replacement flow")
	}
}

func TestPeerInboundPolicy(t *testing.T) {
	for _, ranges := range [][]protocol.VNetPeerPortRange{
		{{Start: 0, End: 1}}, {{Start: 2, End: 1}},
		{{Start: 1, End: 2}, {Start: 2, End: 3}},
		{{Start: 4, End: 4}, {Start: 1, End: 2}},
	} {
		if validPeerPorts(ranges) {
			t.Errorf("accepted invalid inbound policy %v", ranges)
		}
	}
	offer := protocol.VNetPeerOffer{InboundTCP: []protocol.VNetPeerPortRange{{Start: 1, End: 22}, {Start: 80, End: 65535}}}
	if !validPeerPorts(offer.InboundTCP) || !peerPortAllowed(offer, packetdata.ProtocolTCP, 22) ||
		!peerPortAllowed(offer, packetdata.ProtocolTCP, 65535) || peerPortAllowed(offer, packetdata.ProtocolTCP, 23) ||
		peerPortAllowed(offer, packetdata.ProtocolUDP, 80) {
		t.Fatal("inbound policy lost a boundary, gap or protocol constraint")
	}
}

func TestPeerOfferRetirementCancelsProbesAndReleasesCapacity(t *testing.T) {
	endpoint := &PeerEndpoint{context: t.Context(), clientID: "local", offers: make(map[uint64]*peerOfferState)}
	offer := protocol.VNetPeerOffer{
		PeerGeneration: 1, PeerClientID: "remote", PeerVirtualIP: "172.20.0.3",
		PeerFingerprint: strings.Repeat("a", 64),
		PairTicket:      base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		Role:            protocol.VNetPeerRoleServer, ExpiresAtUnixMS: time.Now().Add(time.Minute).UnixMilli(),
	}
	invalid := offer
	invalid.InboundUDP = []protocol.VNetPeerPortRange{{Start: 2, End: 1}}
	if err := endpoint.ApplyOffer(invalid); err == nil || len(endpoint.offers) != 0 {
		t.Fatal("invalid policy reached peer discovery")
	}
	for i := range limits.HardMaxPeersPerNode {
		endpoint.offers[uint64(i+2)] = &peerOfferState{}
	}
	if err := endpoint.ApplyOffer(offer); err == nil {
		t.Fatal("excess offer admitted")
	}
	delete(endpoint.offers, 2)
	if err := endpoint.ApplyOffer(offer); err != nil {
		t.Fatal(err)
	}
	state := endpoint.offers[1]
	endpoint.failPath(state, "probe_timeout")
	endpoint.failPath(state, "duplicate")
	if endpoint.offers[1] != nil || state.probeContext.Err() != context.Canceled {
		t.Fatal("failed offer kept its timer or capacity")
	}
	offer.PeerGeneration = 2
	if err := endpoint.ApplyOffer(offer); err != nil {
		t.Fatal(err)
	}
	state = endpoint.offers[2]
	endpoint.Revoke(protocol.VNetPeerRevoke{PeerGeneration: 2, PeerClientID: "remote"})
	if state.probeContext.Err() != context.Canceled {
		t.Fatal("revocation retained probe tasks")
	}
	endpoint.waitGroup.Wait()
}

func TestPeerSendPinsRelayAndPreservesNewerActivity(t *testing.T) {
	now := time.Unix(100, 0)
	endpoint := &PeerEndpoint{mtu: 1150}
	flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), SourcePort: 50000, DestinationPort: 8080}
	if sent, err := endpoint.Send(flow, []byte{1}, now); sent || err != nil {
		t.Fatal("missing path should use relay")
	}
	key := packetdata.MakeKey(flow)
	if route, ok := endpoint.flows.Get(key); !ok || route.direct {
		t.Fatal("first send returned without recording relay ownership")
	}
	endpoint.MarkRelay(flow, now.Add(-time.Second))
	if route, ok := endpoint.flows.Get(key); !ok || !route.expiresAt.Equal(now.Add(peerUDPFlowIdle)) {
		t.Fatal("older packet shortened relay lifetime")
	}
}

func TestPeerFullTableRejectsUntrackedRelayFlows(t *testing.T) {
	now := time.Unix(100, 0)
	endpoint := &PeerEndpoint{mtu: 1150}
	flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), SourcePort: 50000, DestinationPort: 8080}
	endpoint.MarkRelay(flow, now)
	for i := range peerMaximumTrackedFlows - 1 {
		endpoint.flows.Set(packetdata.Key{FirstPort: uint16(i)}, peerFlowRoute{expiresAt: now.Add(time.Minute)})
	}
	if handled, err := endpoint.Send(flow, []byte{1}, now); handled || err != nil {
		t.Fatalf("full table blocked an established relay flow: %v", err)
	}
	if !endpoint.MarkRelay(flow, now) {
		t.Fatal("full table blocked delivery of an established relay flow")
	}
	next := flow
	next.SourcePort++
	syn := next
	syn.Protocol, syn.TCPFlags = packetdata.ProtocolTCP, 2
	for _, opener := range []packetdata.Flow{next, syn} {
		if handled, err := endpoint.Send(opener, []byte{1}, now); !handled || err != nil {
			t.Errorf("untracked protocol %d packet escaped to relay: %v", opener.Protocol, err)
		}
		if endpoint.MarkRelay(opener, now) {
			t.Errorf("untracked protocol %d packet admitted for local delivery", opener.Protocol)
		}
		if _, ok := endpoint.flows.Get(packetdata.MakeKey(opener)); ok {
			t.Fatal("new flow displaced a live entry")
		}
	}
	if endpoint.capacityRejected != 4 || endpoint.flows.Len() != peerMaximumTrackedFlows {
		t.Fatalf("capacity rejections = %d, entries = %d", endpoint.capacityRejected, endpoint.flows.Len())
	}

	// Once a slot opens, accept the retried datagram and pin both directions.
	endpoint.flows.Delete(packetdata.Key{})
	if handled, err := endpoint.Send(next, []byte{1}, now); handled || err != nil {
		t.Fatalf("relay admission did not recover: %v", err)
	}
	state := &peerOfferState{active: true, offer: protocol.VNetPeerOffer{
		PeerGeneration: 1, InboundUDP: []protocol.VNetPeerPortRange{{Start: 50000, End: 50002}},
	}}
	endpoint.offers = map[uint64]*peerOfferState{1: state}
	endpoint.flows.Delete(packetdata.Key{FirstPort: 1})
	reply := next
	reply.SourceIP, reply.DestinationIP = next.DestinationIP, next.SourceIP
	reply.SourcePort, reply.DestinationPort = next.DestinationPort, next.SourcePort
	if endpoint.authorizeInbound(state, reply, now) {
		t.Fatal("direct activation migrated an established relay flow")
	}
	reply.DestinationPort++
	if !endpoint.authorizeInbound(state, reply, now) {
		t.Fatal("a new flow could not use the newly active direct path")
	}
}

func TestPeerFlowExpiryIsCheckedBetweenCleanupTicks(t *testing.T) {
	now := time.Unix(100, 0)
	key := packetdata.Key{Protocol: packetdata.ProtocolUDP}
	endpoint := &PeerEndpoint{}
	endpoint.flows.Set(key, peerFlowRoute{direct: true, expiresAt: now})
	if _, exists := endpoint.flowLocked(key, now); exists {
		t.Fatal("expired flow was authorized between cleanup ticks")
	}
}

func testVNetConfiguration() config.VirtualNetworkConfig {
	return config.VirtualNetworkConfig{
		Enabled:        true,
		CIDR:           "172.20.0.0/16",
		ServerIP:       "172.20.0.1",
		PacketChannels: 4,
		ServerPorts:    config.VNetPortPermissions{TCP: config.PortList{{Start: 22, End: 22}}},
		Nodes: []config.VNetNodeConfig{
			{ClientID: "client-a", IP: "172.20.0.2"},
			{
				ClientID: "client-b",
				IP:       "172.20.0.3",
				Ports:    config.VNetPortPermissions{TCP: config.PortList{{Start: 8080, End: 8080}}},
			},
		},
	}
}

func BenchmarkPeerEstablishedFlow(b *testing.B) {
	endpoint := &PeerEndpoint{context: b.Context()}
	expires := time.Now().Add(time.Hour)
	for i := range peerMaximumTrackedFlows - 1 {
		key := packetdata.Key{FirstPort: uint16(i)}
		endpoint.flows.Set(key, peerFlowRoute{expiresAt: expires})
	}
	flow := packetdata.Flow{
		Protocol: packetdata.ProtocolUDP, SourceIP: netip.MustParseAddr("172.20.0.2"), SourcePort: 1234,
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 5678,
	}
	endpoint.MarkRelay(flow, time.Now())
	endpoint.waitGroup.Go(endpoint.expireFlows)
	b.Cleanup(endpoint.waitGroup.Wait)
	b.ReportAllocs()
	for b.Loop() {
		endpoint.MarkRelay(flow, time.Now())
	}
}

func TestDirectResetRetiresBothLocalAndCenterFlow(t *testing.T) {
	router, err := vnet.NewRouter(testVNetConfiguration(), 1)
	if err != nil {
		t.Fatal(err)
	}
	router.ActivateClient("client-a")
	router.ActivateClient("client-b")
	now := time.Unix(100, 0)
	first := packetdata.Flow{Protocol: packetdata.ProtocolTCP, SourceIP: netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), SourcePort: 50000, DestinationPort: 8080, TCPFlags: 2}
	if _, err := router.AuthorizePeerFlow("client-a", first, now); err != nil {
		t.Fatal(err)
	}
	state := &peerOfferState{active: true, offer: protocol.VNetPeerOffer{PeerGeneration: 1, PeerClientID: "client-b"}}
	endpoint := &PeerEndpoint{virtualIP: first.SourceIP, offers: map[uint64]*peerOfferState{1: state}}
	key, _ := peerFlowKey(first)
	if !endpoint.admitFlowLocked(first, now) {
		t.Fatal("local admission rejected")
	}
	endpoint.flows.Set(key, peerFlowRoute{direct: true, generation: 1, opener: first,
		renewAt: now.Add(time.Minute), expiresAt: now.Add(peerTCPFlowIdle)})
	resets := 0
	endpoint.SetFlowOpener(func(generation uint64, peerID string, flow packetdata.Flow) error {
		if generation != 1 || peerID != "client-b" || flow.SourceIP != first.SourceIP || !flow.IsTCPReset() {
			t.Fatal("incorrect retirement metadata")
		}
		resets++
		router.RetirePeerFlow("client-a", flow)
		router.RetirePeerFlow("client-a", flow)
		return nil
	})
	reset := packetdata.Flow{Protocol: first.Protocol, SourceIP: first.DestinationIP, SourcePort: first.DestinationPort,
		DestinationIP: first.SourceIP, DestinationPort: first.SourcePort, TCPFlags: packetdata.TCPResetFlag}
	if !endpoint.authorizeInbound(state, reset, now) || resets != 1 || endpoint.flows.Len() != 0 ||
		endpoint.admission.Count(first.SourceIP, first.DestinationIP) != 0 {
		t.Fatal("reset leaked a direct flow")
	}
	first.SourcePort++
	if _, err := router.AuthorizePeerFlow("client-a", first, now); err != nil {
		t.Fatal("center capacity was not released", err)
	}
	endpoint.MarkRelay(first, now)
	first.TCPFlags = packetdata.TCPResetFlag
	endpoint.MarkRelay(first, now)
	if endpoint.flows.Len() != 0 {
		t.Fatal("relay pin retained after reset")
	}
}
