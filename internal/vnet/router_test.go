package vnet

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/vnet/internal/flowcontrol"
	"github.com/acexy/portway/internal/vnet/internal/testpacket"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func TestRouterPairQuotaAndRevocationRelease(t *testing.T) {
	router := newOnlineRouter(t, testVNetConfiguration(), routerMaximumNodeFlows*2)
	now := time.Unix(100, 0)
	for index := 0; index < flowcontrol.MaximumPairFlows; index++ {
		now = now.Add(10 * time.Millisecond)
		packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, uint16(10000+index), [4]byte{172, 20, 0, 3}, 8080)
		if _, err := router.RouteClientPacket("client-a", packet, now); err != nil {
			t.Fatal(err)
		}
	}
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", packet, now); !errors.Is(err, ErrFlowCapacity) {
		t.Fatalf("node exceeded its quota: %v", err)
	}
	router.RemoveClient("client-a")
	if len(router.nodeFlows) != 0 || len(router.flows) != 0 {
		t.Fatal("session revocation leaked flow quota")
	}
	router.ActivateClient("client-a")
	if _, err := router.RouteClientPacket("client-a", packet, now); err != nil {
		t.Fatal(err)
	}
	packet[33] = 0x04
	if _, err := router.RouteClientPacket("client-a", packet, now); err != nil {
		t.Fatal(err)
	}
	if len(router.nodeFlows) != 0 {
		t.Fatal("RST leaked flow quota")
	}
}

func TestQueuedPacketRevocationIsScopedToBothEndpoints(t *testing.T) {
	configuration := testVNetConfiguration()
	configuration.Nodes = append(configuration.Nodes, config.VNetNodeConfig{ClientID: "client-c", IP: "172.20.0.4"})
	router := newOnlineRouter(t, configuration, 32)
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	route := func() Destination {
		destination, err := router.RouteClientPacket("client-a", packet, time.Now())
		if err != nil || !router.IsCurrent(destination) {
			t.Fatalf("unable to route packet: %v", err)
		}
		return destination
	}
	destination := route()
	router.RemoveClient("client-c")
	if !router.IsCurrent(destination) {
		t.Fatal("unrelated client revoked a queued packet")
	}
	for _, client := range []string{"client-a", "client-b"} {
		router.RemoveClient(client)
		if router.IsCurrent(destination) {
			t.Fatalf("packet survived disconnect of %s", client)
		}
		router.ActivateClient(client)
		destination = route()
	}
	if err := router.ApplyPolicy(configuration); err != nil || router.IsCurrent(destination) {
		t.Fatalf("old packet survived policy publication: %v", err)
	}
}

func TestRouterAuthorizesRequestAndReply(t *testing.T) {
	router := testRouter(t)
	now := time.Unix(1, 0)
	request := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	destination, err := router.RouteClientPacket("client-a", request, now)
	if err != nil {
		t.Fatalf("route request: %v", err)
	}
	if destination.Kind != DestinationClient || destination.ClientID != "client-b" {
		t.Fatalf("unexpected request destination: %+v", destination)
	}
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatalf("retransmitted SYN: %v", err)
	}
	reply := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	// Exercise both the established read path and the scheduled cleanup path.
	for _, delay := range []time.Duration{time.Millisecond, time.Second} {
		if _, err := router.RouteClientPacket("client-b", reply, now.Add(delay)); !errors.Is(err, ErrFlowRejected) {
			t.Fatalf("reverse SYN inherited existing authorization: %v", err)
		}
	}
	for _, flags := range []byte{0x12, 0x10} {
		reply[33] = flags
		destination, err = router.RouteClientPacket("client-b", reply, now.Add(2*time.Second))
		if err != nil || destination.ClientID != "client-a" {
			t.Fatalf("reply flags %#x: %+v, %v", flags, destination, err)
		}
	}
}

func TestRouterRejectsSpoofingAndUnsolicitedReply(t *testing.T) {
	router := testRouter(t)
	now := time.Unix(1, 0)
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 9}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", packet, now); !errors.Is(err, ErrSourceRejected) {
		t.Fatalf("expected spoofing rejection, got %v", err)
	}
	packet = testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	packet[33] = 0x10
	if _, err := router.RouteClientPacket("client-b", packet, now); !errors.Is(err, ErrFlowRejected) {
		t.Fatalf("expected unsolicited reply rejection, got %v", err)
	}
}

func TestRouterAuthorizesDirectFlowForRelayFallback(t *testing.T) {
	router := testRouter(t)
	now := time.Unix(1, 0)
	flow := packetdata.Flow{
		Protocol:      packetdata.ProtocolTCP,
		SourceIP:      netip.MustParseAddr("172.20.0.2"),
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 8080,
		TCPFlags: 0x02,
	}
	if _, err := router.AuthorizePeerFlow("client-a", flow, now); !errors.Is(err, packetdata.ErrInvalidPacket) {
		t.Fatalf("registered a zero-port direct flow: %v", err)
	}
	flow.SourcePort = 50000
	destination, err := router.AuthorizePeerFlow("client-a", flow, now)
	if err != nil || destination.Kind != DestinationClient || destination.ClientID != "client-b" {
		t.Fatalf("authorize direct flow: destination=%+v err=%v", destination, err)
	}
	reply := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	reply[33] = 0x10
	destination, err = router.RouteClientPacket("client-b", reply, now.Add(time.Millisecond))
	if err != nil || destination.ClientID != "client-a" {
		t.Fatalf("relay fallback reply: destination=%+v err=%v", destination, err)
	}
}

func TestRouterPolicyReloadRevokesFlow(t *testing.T) {
	router := testRouter(t)
	now := time.Unix(1, 0)
	request := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatalf("route request: %v", err)
	}
	configuration := testVNetConfiguration()
	configuration.Nodes[1].Ports = config.VNetPortPermissions{}
	if err := router.ApplyPolicy(configuration); err != nil {
		t.Fatalf("apply policy: %v", err)
	}
	reply := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	reply[33] = 0x10
	if _, err := router.RouteClientPacket("client-b", reply, now.Add(time.Millisecond)); !errors.Is(err, ErrFlowRejected) {
		t.Fatalf("expected revoked flow rejection, got %v", err)
	}
}

func TestRouterAddressMigrationDropsOverlappingFlows(t *testing.T) {
	for _, change := range []func(*config.VirtualNetworkConfig){
		func(network *config.VirtualNetworkConfig) { network.CIDR = "172.20.0.0/24" },
		func(network *config.VirtualNetworkConfig) { network.ServerIP = "172.20.0.10" },
	} {
		router := testRouter(t)
		packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
		if _, err := router.RouteClientPacket("client-a", packet, time.Now()); err != nil {
			t.Fatal(err)
		}
		configuration := testVNetConfiguration()
		change(&configuration)
		if err := router.ApplyPolicy(configuration); err != nil {
			t.Fatal(err)
		}
		if router.Statistics().Active != 0 {
			t.Fatal("network migration retained old flows")
		}
		if _, err := router.RouteClientPacket("client-a", packet, time.Now()); !errors.Is(err, ErrFlowRejected) {
			t.Fatalf("network migration retained online endpoints: %v", err)
		}
	}
}

func TestRouterPolicyReloadRevokesDeletedClientFlows(t *testing.T) {
	router := testRouter(t)
	now := time.Unix(1, 0)
	request := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 1}, 22)
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatalf("route request: %v", err)
	}
	configuration := testVNetConfiguration()
	configuration.Nodes = configuration.Nodes[1:]
	if err := router.ApplyPolicy(configuration); err != nil {
		t.Fatalf("apply policy: %v", err)
	}
	reply := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 1}, 22, [4]byte{172, 20, 0, 2}, 50000)
	reply[33] = 0x10
	if _, err := router.RouteServerPacket(reply, now.Add(time.Millisecond)); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("expected deleted client flow to be revoked, got %v", err)
	}
}

func TestRouterRemoveClientRevokesRelatedFlows(t *testing.T) {
	router := testRouter(t)
	now := time.Unix(1, 0)
	request := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatalf("route request: %v", err)
	}
	router.RemoveClient("client-a")
	reply := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	reply[33] = 0x10
	if _, err := router.RouteClientPacket("client-b", reply, now); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("offline node was still reachable: %v", err)
	}
	router.ActivateClient("client-a")
	if _, err := router.RouteClientPacket("client-b", reply, now.Add(time.Millisecond)); !errors.Is(err, ErrFlowRejected) {
		t.Fatalf("expected disconnected client flow to be revoked, got %v", err)
	}
}

func TestRouterReassignedIPDoesNotInheritPreviousFlows(t *testing.T) {
	router := testRouter(t)
	now := time.Now()
	request := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatal(err)
	}
	configuration := testVNetConfiguration()
	configuration.Nodes[1].ClientID = "replacement-client"
	if err := router.ApplyPolicy(configuration); err != nil {
		t.Fatal(err)
	}
	if _, err := router.RouteClientPacket("client-a", request, now); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("new IP owner inherited online status: %v", err)
	}
	router.ActivateClient("replacement-client")
	reply := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	reply[33] = 0x10
	if _, err := router.RouteClientPacket("replacement-client", reply, now); !errors.Is(err, ErrFlowRejected) {
		t.Fatalf("new IP owner inherited old flow authorization: %v", err)
	}
}

func testRouter(t *testing.T) *Router {
	t.Helper()
	return newOnlineRouter(t, testVNetConfiguration(), 16)
}

func newOnlineRouter(t testing.TB, configuration config.VirtualNetworkConfig, maxFlows int) *Router {
	t.Helper()
	router, err := NewRouter(configuration, maxFlows)
	if err != nil {
		t.Fatalf("create router: %v", err)
	}
	for _, node := range configuration.Nodes {
		router.ActivateClient(node.ClientID)
	}
	return router
}

func TestRouterCapacityCleanupIsRateLimited(t *testing.T) {
	router := testRouter(t)
	router.maxFlows = 1
	now := time.Unix(1, 0)
	request := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatal(err)
	}
	other := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50001, [4]byte{172, 20, 0, 3}, 8080)
	if _, err := router.RouteClientPacket("client-a", other, now); !errors.Is(err, ErrFlowCapacity) {
		t.Fatalf("full router = %v", err)
	}
	// Make the occupied entry expire before the next capacity scan is permitted.
	for key, state := range router.flows {
		state.expiresAt = now.Add(time.Millisecond)
		router.flows[key] = state
	}
	if _, err := router.RouteClientPacket("client-a", other, now.Add(2*time.Millisecond)); !errors.Is(err, ErrFlowCapacity) {
		t.Fatalf("unexpected repeated capacity scan: %v", err)
	}
	if _, err := router.RouteClientPacket("client-a", other, now.Add(time.Second)); err != nil {
		t.Fatalf("expired capacity was not recovered: %v", err)
	}
}

func testVNetConfiguration() config.VirtualNetworkConfig {
	return config.VirtualNetworkConfig{
		Enabled:        true,
		CIDR:           "172.20.0.0/16",
		ServerIP:       "172.20.0.1",
		PacketChannels: 4,
		ServerPorts: config.VNetPortPermissions{TCP: config.ForwardPortPermission{
			PortRanges: []config.PortRange{{Start: 22, End: 22}},
		}},
		Nodes: []config.VNetNodeConfig{
			{ClientID: "client-a", IP: "172.20.0.2"},
			{
				ClientID: "client-b",
				IP:       "172.20.0.3",
				Ports: config.VNetPortPermissions{TCP: config.ForwardPortPermission{
					PortRanges: []config.PortRange{{Start: 8080, End: 8080}},
				}},
			},
		},
	}
}

func TestRouterCapacityCleanupIsBoundedAndReleasesIndices(t *testing.T) {
	const total = 3 * routerCleanupBatchSize
	router := newOnlineRouter(t, testVNetConfiguration(), total)
	now := time.Unix(100, 0)
	packet := func(port uint16) []byte {
		return testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, port, [4]byte{172, 20, 0, 3}, 8080)
	}
	for i := range total {
		now = now.Add(10 * time.Millisecond)
		if _, err := router.RouteClientPacket("client-a", packet(uint16(10000+i)), now); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(router.tcpIdle + time.Second)
	router.nextCleanup = now.Add(time.Second)
	if _, err := router.RouteClientPacket("client-a", packet(50000), now); err != nil {
		t.Fatal(err)
	}
	if len(router.flows) != total-routerCleanupBatchSize+1 {
		t.Fatalf("one admission left %d flows", len(router.flows))
	}
	for range 4 {
		router.removeExpiredLocked(now)
		for i, key := range router.cleanupKeys {
			if state, ok := router.flows[key]; !ok || state.cleanupIndex != i {
				t.Fatalf("invalid cleanup index at %d", i)
			}
		}
	}
	if len(router.flows) != 1 || len(router.cleanupKeys) != 1 {
		t.Fatal("cleanup lost the admitted flow or retained expired entries")
	}
	router.RemoveClient("client-a")
	if len(router.cleanupKeys) != 0 || len(router.nodeFlows) != 0 {
		t.Fatal("client removal retained flow indices or quota")
	}
}

func TestRouterRefreshesChannelIndexWhenChannelCountChanges(t *testing.T) {
	configuration := testVNetConfiguration()
	configuration.PacketChannels = 1
	router := newOnlineRouter(t, configuration, 16)
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	flow, err := packetdata.ParseIPv4(packet)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := router.RouteClientPacket("client-a", packet, now); err != nil {
		t.Fatal(err)
	}
	configuration.PacketChannels = 4
	want, err := packetdata.ChannelIndex(flow, 4)
	if err != nil || want == 0 {
		t.Fatalf("fixture must switch away from channel zero: %d, %v", want, err)
	}
	if err := router.ApplyPolicy(configuration); err != nil {
		t.Fatal(err)
	}
	packet[33] = 0x10
	got, err := router.RouteClientPacket("client-a", packet, now)
	if err != nil || got.ChannelIndex != want {
		t.Fatalf("after channel change: index %d, want %d, error %v", got.ChannelIndex, want, err)
	}
}

func TestRouterConcurrentRefreshAndRevocation(t *testing.T) {
	router := testRouter(t)
	now := time.Now()
	first, second := [4]byte{172, 20, 0, 2}, [4]byte{172, 20, 0, 3}
	request := testpacket.IPv4(packetdata.ProtocolTCP, first, 50000, second, 8080)
	reply := testpacket.IPv4(packetdata.ProtocolTCP, second, 8080, first, 50000)
	reply[33] = 0x10
	destination, err := router.RouteClientPacket("client-a", request, now)
	if err != nil {
		t.Fatal(err)
	}
	request[33] = 0x10
	var workers sync.WaitGroup
	for index := range 32 {
		workers.Go(func() {
			clientID, packet := "client-a", request
			if index%2 == 1 {
				clientID, packet = "client-b", reply
			}
			if _, err := router.RouteClientPacket(clientID, packet, now.Add(time.Duration(index)*time.Millisecond)); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	if _, err := router.RouteClientPacket("client-a", request, now); err != nil {
		t.Fatal(err)
	}
	for _, state := range router.flows {
		if !state.expiresAt.Equal(now.Add(31*time.Millisecond + router.tcpIdle)) {
			t.Fatal("out-of-order packet shortened flow lifetime")
		}
	}
	if _, err := router.RouteClientPacket("client-b", request, now); !errors.Is(err, ErrSourceRejected) {
		t.Fatal("established flow skipped source validation")
	}
	router.RemoveClient("client-a")
	if router.IsCurrent(destination) || router.Statistics().Active != 0 {
		t.Fatal("old flow survived revocation")
	}
}
