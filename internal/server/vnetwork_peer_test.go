package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
	"github.com/acexy/portway/internal/vnet/peer"
)

type pausedPeerNotice struct {
	started  chan struct{}
	resume   chan struct{}
	once     sync.Once
	mutex    sync.Mutex
	deadline time.Time
}

func (notice *pausedPeerNotice) Write(data []byte) (int, error) {
	notice.once.Do(func() { close(notice.started) })
	notice.mutex.Lock()
	deadline := notice.deadline
	notice.mutex.Unlock()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-notice.resume:
	case <-timer.C:
		return 0, context.DeadlineExceeded
	}
	return len(data), nil
}

func TestVNetReloadPublishesPolicyBeforePeerNotices(t *testing.T) {
	configuration := config.DefaultServer().VirtualNetwork
	configuration.Enabled = true
	configuration.Nodes = []config.VNetNodeConfig{
		{ClientID: "client-a", IP: "172.20.0.2"},
		{ClientID: "client-b", IP: "172.20.0.3", Ports: config.VNetPortPermissions{
			TCP: config.ForwardPortPermission{PortRanges: []config.PortRange{{Start: 8080, End: 8080}}},
		}},
	}
	runtime := newServerVNetRuntime(context.Background(), logging.New("test"), configuration, newBlockingVNetDevice())
	defer runtime.Close()
	notice := &pausedPeerNotice{started: make(chan struct{}), resume: make(chan struct{})}
	runtime.attach("client-a", "session-a", 1, authentication.Context{}, control.NewWriter(notice), false)
	runtime.attach("client-b", "session-b", 1, authentication.Context{}, control.NewWriter(discardConnection{}), false)
	runtime.router.ActivateClient("client-a")
	runtime.router.ActivateClient("client-b")
	key, first, second := peerPairKey("client-a", "client-b")
	runtime.peerPairs[key] = &serverVNetPeerPair{generation: 1, firstID: first, secondID: second, active: true}
	candidate := configuration
	candidate.Nodes = append([]config.VNetNodeConfig(nil), configuration.Nodes...)
	candidate.Nodes[1].Ports = config.VNetPortPermissions{}
	done := make(chan struct{})
	go func() { runtime.applyConfiguration(candidate, 2); close(done) }()
	defer func() { close(notice.resume); <-done }()
	select {
	case <-notice.started:
	case <-time.After(time.Second):
		t.Fatal("reload did not reach the peer notice")
	}
	_, err := runtime.router.AuthorizePeerFlow("client-a", packetdata.Flow{
		Protocol: 6, SourceIP: netip.MustParseAddr("172.20.0.2"), SourcePort: 50000,
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 8080, TCPFlags: 2,
	}, time.Now())
	if !errors.Is(err, vnet.ErrFlowRejected) {
		t.Fatalf("blocked peer notice delayed policy revocation: %v", err)
	}
}

func TestPeerRegistrationSurvivesOversizedDatagram(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	sender, err := net.DialUDP("udp4", nil, socket.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	secret := make([]byte, 32)
	fingerprint := fmt.Sprintf("%064x", 1)
	registration, err := peer.EncodePeerSignal(peer.PeerSignal{
		Kind: peer.PeerSignalRegister, ClientID: "client", SessionID: "session", Fingerprint: fingerprint,
	}, secret)
	if err != nil {
		t.Fatal(err)
	}
	server := &serverVNetRuntime{peerConnection: socket, sessions: map[string]serverVNetSession{
		"client": {sessionID: "session", peerRegistrationSecret: secret},
	}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.readPeerRegistrations(socket)
	}()
	for _, payload := range [][]byte{make([]byte, peer.MaximumSignalSize+2), registration} {
		if _, err := sender.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-done:
			t.Fatal("oversized registration stopped the coordinator")
		case <-deadline.C:
			t.Fatal("valid registration was not processed")
		case <-poll.C:
			server.mutex.RLock()
			registered := server.sessions["client"].peerFingerprint == fingerprint
			server.mutex.RUnlock()
			if registered {
				server.stopPeerCoordinator()
				select {
				case <-done:
					return
				case <-deadline.C:
					t.Fatal("closed coordinator kept reading")
				}
			}
		}
	}
}

func TestPeerCandidateBudgetAndLiteralAddressValidation(t *testing.T) {
	invalid := []string{"example.test:7001", "127.0.0.1:7001", "0.0.0.0:7001", "224.0.0.1:7001",
		"192.168.0.1:0", "[::1]:7001", "169.254.0.1:7001", "255.255.255.255:7001"}
	if candidates := normalizePeerCandidates(invalid); len(candidates) != 0 {
		t.Fatalf("invalid host candidates were accepted: %v", candidates)
	}
	values := make([]string, 16)
	for index := range values {
		values[index] = fmt.Sprintf("192.168.0.%d:7001", index+1)
	}
	candidates := normalizePeerCandidates(values)
	if len(candidates) != 15 {
		t.Fatalf("host candidates did not reserve a public candidate slot: %d", len(candidates))
	}
	for _, candidate := range candidates {
		if _, err := netip.ParseAddrPort(candidate.Address); err != nil {
			t.Fatal(err)
		}
	}
	if len(normalizePeerCandidates([]string{values[0], values[0]})) != 1 {
		t.Fatal("duplicate candidates were retained")
	}
}

func TestLatePeerMessagesDoNotFailControlSession(t *testing.T) {
	runtime := &serverVNetRuntime{sessions: map[string]serverVNetSession{
		"client-a": {sessionID: "current"},
	}, peerPairs: make(map[string]*serverVNetPeerPair)}
	if err := runtime.peerStatus("client-a", "current", protocol.VNetPeerStatus{
		PeerGeneration: 1, PeerClientID: "client-b", State: protocol.VNetPeerStateReady,
	}); err != nil {
		t.Fatalf("late ready failed control session: %v", err)
	}
	if err := runtime.updatePeerFlow("client-a", "current", protocol.VNetPeerFlow{
		PeerGeneration: 1, PeerClientID: "client-b",
	}); err != nil {
		t.Fatalf("late flow registration failed control session: %v", err)
	}
	key, first, second := peerPairKey("client-a", "client-b")
	pair := &serverVNetPeerPair{generation: 1, firstID: first, secondID: second,
		retryAfter: time.Now().Add(time.Minute)}
	runtime.peerPairs[key] = pair
	if err := runtime.peerStatus("client-a", "current", protocol.VNetPeerStatus{
		PeerGeneration: 1, PeerClientID: "client-b", State: protocol.VNetPeerStateReady,
	}); err != nil || pair.active {
		t.Fatalf("late ready resurrected failed pair: %v", err)
	}
}

func (notice *pausedPeerNotice) SetWriteDeadline(deadline time.Time) error {
	notice.mutex.Lock()
	notice.deadline = deadline
	notice.mutex.Unlock()
	return nil
}
func (notice *pausedPeerNotice) Close() error { return nil }

func BenchmarkRelayWithoutPeerRegistration(b *testing.B) {
	for _, size := range []int{0, vnetMaximumPeerPairs - 1} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			runtime := &serverVNetRuntime{sessions: make(map[string]serverVNetSession), peerPairs: make(map[string]*serverVNetPeerPair)}
			for i := range size {
				first, second := fmt.Sprint(i), fmt.Sprint(i+1)
				key, _, _ := peerPairKey(first, second)
				runtime.peerPairs[key] = &serverVNetPeerPair{firstID: first, secondID: second}
			}
			runtime.sessions["source"] = serverVNetSession{}
			runtime.sessions["target"] = serverVNetSession{}
			b.ReportAllocs()
			for b.Loop() {
				runtime.offerPeer("source", "target")
			}
		})
	}
}

func TestPeerQuotaSurvivesReplacementAndReleasesOnRemoval(t *testing.T) {
	runtime := &serverVNetRuntime{
		peerPolicies: map[string]peerPolicy{"source": {ip: "172.20.0.2"}, "next": {ip: "172.20.0.3"}},
		sessions:     make(map[string]serverVNetSession),
		peerPairs:    make(map[string]*serverVNetPeerPair),
		peerCounts:   make(map[string]int),
	}
	registered := serverVNetSession{peerFingerprint: "registered"}
	runtime.sessions["source"] = registered
	runtime.sessions["next"] = registered
	for i := range vnetMaximumNodePeers {
		id := fmt.Sprint(i)
		key, first, second := peerPairKey("source", id)
		runtime.storePeerPairLocked(key, &serverVNetPeerPair{firstID: first, secondID: second})
	}
	if runtime.canOfferPeerLocked("source", "next") {
		t.Fatal("full node admitted another pair")
	}
	key, first, second := peerPairKey("source", "0")
	now := time.Now()
	replacement := &serverVNetPeerPair{firstID: first, secondID: second, retryAfter: now}
	runtime.storePeerPairLocked(key, replacement)
	if runtime.peerCounts["source"] != vnetMaximumNodePeers || runtime.peerCounts["0"] != 1 {
		t.Fatal("replacing a generation consumed extra quota")
	}
	runtime.expirePeerPairs(now)
	if !runtime.canOfferPeerLocked("source", "next") || runtime.peerCounts["0"] != 0 {
		t.Fatal("expired pair retained quota")
	}
	runtime.revokePeersLocked("source", "test")
	if len(runtime.peerCounts) != 0 || len(runtime.peerPairs) != 0 {
		t.Fatal("revocation retained pair counts")
	}
}

func TestPeerFlowMessageFlags(t *testing.T) {
	service := &Service{vnetRuntime: &serverVNetRuntime{}}
	session := &controlSession{capabilities: []protocol.Capability{
		protocol.CapabilityVNetIPv4, protocol.CapabilityVNetP2PQUIC,
	}}
	for _, test := range []struct {
		kind    protocol.MessageType
		network uint8
		flags   uint8
		valid   bool
	}{
		{protocol.MessageVNetPeerFlowOpen, packetdata.ProtocolTCP, 0x02, true},
		{protocol.MessageVNetPeerFlowOpen, packetdata.ProtocolTCP, 0x03, false},
		{protocol.MessageVNetPeerFlowOpen, packetdata.ProtocolTCP, 0x06, false},
		{protocol.MessageVNetPeerFlowOpen, packetdata.ProtocolTCP, 0x14, false},
		{protocol.MessageVNetPeerFlowOpen, packetdata.ProtocolUDP, 0, true},
		{protocol.MessageVNetPeerFlowOpen, packetdata.ProtocolUDP, 0x02, false},
		{protocol.MessageVNetPeerFlowClose, packetdata.ProtocolTCP, packetdata.TCPResetFlag, true},
		{protocol.MessageVNetPeerFlowClose, packetdata.ProtocolTCP, 0x14, false},
		{protocol.MessageVNetPeerFlowClose, packetdata.ProtocolUDP, packetdata.TCPResetFlag, false},
	} {
		payload := fmt.Sprintf(`{"peer_generation":1,"peer_client_id":"other","protocol":%d,"tcp_flags":%d}`, test.network, test.flags)
		err := service.handleVNetMessage(session, protocol.Envelope{Type: test.kind, Payload: []byte(payload)})
		if (err == nil) != test.valid {
			t.Errorf("%s %s: %v", test.kind, payload, err)
		}
	}
}
