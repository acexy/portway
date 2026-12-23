package registry

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
)

func mirrorPublic(port uint16) config.ProxyMirrorPublicConfig {
	return config.ProxyMirrorPublicConfig{
		PortRanges: []config.PortRange{{Start: port, End: port}},
	}
}

func TestManagedReservationRejectsSharedClientBinding(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	if err := manager.ConfigureManagedReservations(
		map[string]config.ManagedClientConfig{
			"managed-client": {
				Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client"},
				Configuration: config.ManagedConfiguration{
					Proxies: []config.ProxyConfig{{
						Name: "managed", Type: "tcp", Public: config.ProxyPublicConfig{Port: port},
					}},
				},
			},
		},
	); err != nil {
		t.Fatal(err)
	}
	manager.Attach("shared-client", "shared-session", nil)

	result := manager.Sync(
		"shared-client",
		"shared-session",
		"request-one",
		SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("shared", port),
			},
		},
	)
	if result.Status != SyncStatusRejected ||
		result.Error == nil ||
		result.Error.Code != ErrorPortConflict {
		t.Fatalf("managed reservation did not reject shared binding: %+v", result)
	}
}

func TestMirrorGroupAllowsGovernedClientsToShareTCPPort(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{
		Governed: []config.ProxyMirrorGroupConfig{{
			Name: "mirror", Type: protocol.ProxyTypeTCP,
			Public:          mirrorPublic(port),
			PrimaryClientID: "client-a", ClientIDs: []string{"client-a", "client-b"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, clientID := range []string{"client-a", "client-b"} {
		manager.AttachAuthenticated(
			clientID,
			"session-"+clientID,
			nil,
			authentication.Context{Mode: authentication.ModeGoverned, ClientID: clientID},
			10,
		)
		result := manager.Sync(
			clientID,
			"session-"+clientID,
			"request-"+clientID,
			SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("proxy-"+clientID, port),
			}},
		)
		if result.Status != SyncStatusApplied {
			t.Fatalf("register %s: %+v", clientID, result)
		}
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	group := manager.tcpMirrorGroups[port]
	if group == nil || len(group.tcpMembers) != 2 {
		t.Fatalf("unexpected mirror members: %+v", group)
	}
	if manager.endpointBindings[port] != nil {
		t.Fatal("mirror endpoint was assigned an exclusive binding")
	}
}

func TestMirrorGroupCreatesTCPPortLazilyAndReleasesLastMember(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	firstPort := uint16(reserveTCPAddress(t).Port)
	secondPort := uint16(reserveTCPAddress(t).Port)
	if firstPort > secondPort {
		firstPort, secondPort = secondPort, firstPort
	}
	if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{
		Governed: []config.ProxyMirrorGroupConfig{{
			Name: "mirror", Type: protocol.ProxyTypeTCP,
			Public: config.ProxyMirrorPublicConfig{PortRanges: []config.PortRange{
				{Start: firstPort, End: firstPort},
				{Start: secondPort, End: secondPort},
			}},
			PrimaryClientID: "client-a", ClientIDs: []string{"client-a"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	for _, port := range []uint16{firstPort, secondPort} {
		group := manager.tcpMirrorGroups[port]
		if group == nil || group.port != port {
			manager.mutex.Unlock()
			t.Fatalf("mirror group %d was not configured", port)
		}
		if group.tcpEndpoint != nil || manager.endpoints[port] != nil {
			manager.mutex.Unlock()
			t.Fatalf("mirror endpoint %d was created without a member", port)
		}
	}
	manager.mutex.Unlock()

	manager.AttachAuthenticated(
		"client-a", "session-a", nil,
		authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client-a"}, 10,
	)
	result := manager.Sync(
		"client-a", "session-a", "request-a",
		SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
			tcpProxyDeclaration("proxy-a", firstPort),
		}},
	)
	if result.Status != SyncStatusApplied {
		t.Fatalf("register mirror member: %+v", result)
	}
	manager.mutex.Lock()
	if manager.tcpMirrorGroups[firstPort].tcpEndpoint == nil || manager.endpoints[firstPort] == nil {
		manager.mutex.Unlock()
		t.Fatal("first mirror member did not create its endpoint")
	}
	if manager.tcpMirrorGroups[secondPort].tcpEndpoint != nil || manager.endpoints[secondPort] != nil {
		manager.mutex.Unlock()
		t.Fatal("unused mirror port unexpectedly created an endpoint")
	}
	manager.mutex.Unlock()

	manager.Remove("client-a", "session-a")
	manager.mutex.Lock()
	endpoint := manager.tcpMirrorGroups[firstPort].tcpEndpoint
	registeredEndpoint := manager.endpoints[firstPort]
	manager.mutex.Unlock()
	if endpoint != nil || registeredEndpoint != nil {
		t.Fatal("last mirror member removal did not release its endpoint")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(firstPort))))
	if err != nil {
		t.Fatalf("released mirror port cannot be rebound: %v", err)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMirrorGroupCreatesUDPPortLazilyAndReleasesLastMember(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveUDPAddress(t).Port)
	if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{
		Governed: []config.ProxyMirrorGroupConfig{{
			Name: "mirror", Type: protocol.ProxyTypeUDP,
			Public:          mirrorPublic(port),
			PrimaryClientID: "client-a", ClientIDs: []string{"client-a"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	group := manager.udpMirrorGroups[port]
	endpoint := manager.udpEndpoints[port]
	manager.mutex.Unlock()
	if group == nil || group.udpEndpoint != nil || endpoint != nil {
		t.Fatal("UDP mirror endpoint was created without a member")
	}

	manager.AttachAuthenticated(
		"client-a", "session-a", nil,
		authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client-a"}, 10,
	)
	result := manager.Sync(
		"client-a", "session-a", "request-a",
		SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
			udpProxyDeclaration("proxy-a", port),
		}},
	)
	if result.Status != SyncStatusApplied {
		t.Fatalf("register UDP mirror member: %+v", result)
	}
	manager.mutex.Lock()
	endpoint = manager.udpEndpoints[port]
	manager.mutex.Unlock()
	if endpoint == nil {
		t.Fatal("first UDP mirror member did not create its endpoint")
	}

	manager.Remove("client-a", "session-a")
	manager.mutex.Lock()
	groupEndpoint := manager.udpMirrorGroups[port].udpEndpoint
	registeredEndpoint := manager.udpEndpoints[port]
	manager.mutex.Unlock()
	if groupEndpoint != nil || registeredEndpoint != nil {
		t.Fatal("last UDP mirror member removal did not release its endpoint")
	}
	connection, err := net.ListenUDP("udp", &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"), Port: int(port),
	})
	if err != nil {
		t.Fatalf("released UDP mirror port cannot be rebound: %v", err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMirrorGroupRejectsUnlistedClient(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{
		Governed: []config.ProxyMirrorGroupConfig{{
			Name: "mirror", Type: protocol.ProxyTypeTCP,
			Public:          mirrorPublic(port),
			PrimaryClientID: "client-a", ClientIDs: []string{"client-a"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	manager.AttachAuthenticated(
		"client-b", "session-b", control.NewWriter(&bytes.Buffer{}),
		authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client-b"}, 10,
	)
	result := manager.Sync(
		"client-b", "session-b", "request-b",
		SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
			tcpProxyDeclaration("proxy-b", port),
		}},
	)
	if result.Status != SyncStatusRejected || result.Error == nil ||
		result.Error.Code != ErrorMirrorMemberNotAllowed {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestMirrorGroupHotReloadReusesEndpointAndChangesPrimary(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	configuration := func(primary string) config.ProxyMirrorConfig {
		return config.ProxyMirrorConfig{Governed: []config.ProxyMirrorGroupConfig{{
			Name: "mirror", Type: protocol.ProxyTypeTCP,
			Public:          mirrorPublic(port),
			PrimaryClientID: primary, ClientIDs: []string{"client-a", "client-b"},
		}}}
	}
	if err := manager.ConfigureMirrorGroups(configuration("client-a")); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	endpoint := manager.tcpMirrorGroups[port].tcpEndpoint
	manager.mutex.Unlock()
	if err := manager.ConfigureMirrorGroups(configuration("client-b")); err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	group := manager.tcpMirrorGroups[port]
	if group.tcpEndpoint != endpoint {
		t.Fatal("hot reload replaced an unchanged public endpoint")
	}
	if group.configuration.PrimaryClientID != "client-b" {
		t.Fatal("hot reload did not replace the primary ClientID")
	}
}

func TestManagedMirrorGroupAllowsSharedReservationAndBindings(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	groupConfiguration := config.ProxyMirrorConfig{Managed: []config.ProxyMirrorGroupConfig{{
		Name: "managed-mirror", Type: protocol.ProxyTypeTCP,
		Public:          mirrorPublic(port),
		PrimaryClientID: "managed-a", ClientIDs: []string{"managed-a", "managed-b"},
	}}}
	if err := manager.ConfigureMirrorGroups(groupConfiguration); err != nil {
		t.Fatal(err)
	}
	clients := map[string]config.ManagedClientConfig{}
	for _, clientID := range []string{"managed-a", "managed-b"} {
		clients[clientID] = config.ManagedClientConfig{
			Authentication: config.ClientAuthenticationConfig{ClientID: clientID},
			Configuration: config.ManagedConfiguration{Revision: 1, Proxies: []config.ProxyConfig{{
				Name: clientID + "-proxy", Type: protocol.ProxyTypeTCP,
				Public: config.ProxyPublicConfig{Port: port},
			}}},
		}
	}
	if err := manager.ConfigureManagedReservations(clients); err != nil {
		t.Fatal(err)
	}
	for _, clientID := range []string{"managed-a", "managed-b"} {
		manager.AttachAuthenticated(
			clientID, "session-"+clientID, nil,
			authentication.Context{Mode: authentication.ModeManaged, ClientID: clientID}, 10,
		)
		result := manager.Sync(
			clientID, "session-"+clientID, "request-"+clientID,
			SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration(clientID+"-proxy", port),
			}},
		)
		if result.Status != SyncStatusApplied {
			t.Fatalf("register %s: %+v", clientID, result)
		}
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if len(manager.tcpMirrorGroups[port].tcpMembers) != 2 {
		t.Fatal("managed mirror members were not registered")
	}
}

func TestMirrorSnapshotHasNoResponderWhenPrimaryIsOffline(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{
		Governed: []config.ProxyMirrorGroupConfig{{
			Name: "mirror", Type: protocol.ProxyTypeTCP,
			Public:          mirrorPublic(port),
			PrimaryClientID: "client-a", ClientIDs: []string{"client-a", "client-b"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	manager.AttachAuthenticated(
		"client-b", "session-b", control.NewWriter(&bytes.Buffer{}),
		authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client-b"}, 10,
	)
	result := manager.Sync(
		"client-b", "session-b", "request-b",
		SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
			tcpProxyDeclaration("proxy-b", port),
		}},
	)
	if result.Status != SyncStatusApplied {
		t.Fatalf("register mirror: %+v", result)
	}
	manager.Activate("client-b", "session-b")
	manager.mutex.Lock()
	group := manager.tcpMirrorGroups[port]
	manager.mutex.Unlock()
	targets := manager.snapshotMirrorTCPTargets(group)
	if len(targets) != 1 || targets[0].ClientID == group.configuration.PrimaryClientID {
		t.Fatalf("offline Primary unexpectedly elected a responder: %+v", targets)
	}
}

func TestProxySyncRejectsEmptyDeclaration(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)
	result := manager.Sync(
		"client-one",
		"session-one",
		"request-one",
		SyncRequest{Revision: 1},
	)
	if result.Status != SyncStatusRejected ||
		result.Error == nil ||
		result.Error.Code != ErrorInvalidProxy ||
		result.Error.Retryable {
		t.Fatalf("expected permanent empty proxy rejection, got %+v", result)
	}
}

func TestProxySyncRejectsOversizedRequestIDWithoutCaching(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.Attach("client-a", "session-a", nil)
	result := manager.Sync(
		"client-a",
		"session-a",
		strings.Repeat("x", 129),
		SyncRequest{Revision: 1},
	)
	if result.Status != SyncStatusRejected ||
		result.Error == nil || result.Error.Code != ErrorInvalidRequest {
		t.Fatalf("unexpected result: %+v", result)
	}
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.clients["client-a"].lastRequestID != "" {
		t.Fatal("invalid request ID entered the replay cache")
	}
}

func TestManagedReservationTransactionPublishesOnlyOnCommit(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	transaction, err := manager.BeginManagedReservationUpdate(
		map[string]config.ManagedClientConfig{
			"managed-a": {
				Authentication: config.ClientAuthenticationConfig{ClientID: "managed-a"},
				Configuration: config.ManagedConfiguration{Proxies: []config.ProxyConfig{{
					Name: "ssh", Type: protocol.ProxyTypeTCP, Public: config.ProxyPublicConfig{Port: 22022},
				}}},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	manager.mutex.Lock()
	if manager.managedTCPPorts[22022] != "" {
		manager.mutex.Unlock()
		t.Fatal("candidate reservation was visible before commit")
	}
	manager.mutex.Unlock()
	transaction.Commit()
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.managedTCPPorts[22022] != "managed-a" {
		t.Fatal("committed reservation was not published")
	}
}

func TestProxySyncRejectsReusedRequestIDWithDifferentPayload(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)
	ports, first := syncWithAvailablePorts(t, 1, reserveTCPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies:  []protocol.ProxyDeclaration{tcpProxyDeclaration("first", ports[0])},
		})
	})
	port := ports[0]
	if first.Status != SyncStatusApplied {
		t.Fatalf("initial synchronization failed: %+v", first.Error)
	}
	second := manager.Sync(
		"client-one", "session-one", "request-one",
		SyncRequest{
			Revision: 2,
			Proxies:  []protocol.ProxyDeclaration{tcpProxyDeclaration("second", port)},
		},
	)
	if second.Status != SyncStatusRejected ||
		second.Error == nil || second.Error.Code != ErrorInvalidRequest {
		t.Fatalf("changed request ID payload was not rejected: %+v", second)
	}
	if manager.clients["client-one"].revision != 1 ||
		manager.clients["client-one"].tcpProxies["first"] == nil {
		t.Fatal("rejected request changed the active proxy generation")
	}
}

func TestProxySyncReplaysOnlyCurrentStandaloneRevision(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)
	ports, first := syncWithAvailablePorts(t, 1, reserveTCPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies:  []protocol.ProxyDeclaration{tcpProxyDeclaration("proxy", ports[0])},
		})
	})
	declaration := tcpProxyDeclaration("proxy", ports[0])
	if first.Status != SyncStatusApplied {
		t.Fatalf("first synchronization failed: %+v", first.Error)
	}
	second := manager.Sync(
		"client-one", "session-one", "request-two",
		SyncRequest{
			Revision: 2,
			Proxies:  []protocol.ProxyDeclaration{declaration},
		},
	)
	if second.Status != SyncStatusApplied {
		t.Fatalf("second synchronization failed: %+v", second.Error)
	}
	replayed := manager.Sync(
		"client-one", "session-one", "request-one",
		SyncRequest{
			Revision: 1,
			Proxies:  []protocol.ProxyDeclaration{declaration},
		},
	)
	if replayed.Error == nil || replayed.Error.Code != ErrorInvalidRequest {
		t.Fatalf("historical request returned a stale result: %+v", replayed)
	}
	current := SyncRequest{Revision: 2, Proxies: []protocol.ProxyDeclaration{declaration}}
	if got := manager.Sync("client-one", "session-one", "retry", current); !reflect.DeepEqual(got, second) {
		t.Fatalf("current replay changed the result: %+v", got)
	}
	result := manager.SyncCoordinated("client-one", "session-one", "retry", current, func(func() bool) bool {
		t.Fatal("replay reached the companion publication")
		return false
	})
	if result.Status != SyncStatusRejected {
		t.Fatal("coordinated replay was accepted")
	}
	if manager.clients["client-one"].revision != 2 {
		t.Fatal("historical idempotent request changed the active revision")
	}
}

func TestHTTPClientCapacityUsesAggregateCounter(t *testing.T) {
	configuration := config.DefaultServer().Proxies.HTTP.HTTPConfig
	configuration.MaxConcurrentRequestsPerClient = 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := link.NewBroker(ctx)
	defer broker.Close()
	manager := New(
		ctx,
		logging.New("test"),
		"127.0.0.1",
		broker,
		true,
		configuration,
	)
	defer manager.Close()
	manager.Attach("client-one", "session-one", nil)
	declaration := protocol.ProxyDeclaration{
		Name: "web", Type: protocol.ProxyTypeHTTP, Domain: "example.test",
	}
	binding, err := manager.newHTTPBinding("client-one", "session-one", declaration)
	if err != nil {
		t.Fatal(err)
	}
	state := manager.clients["client-one"]
	state.active = true
	state.httpProxies[declaration.Name] = binding
	state.httpActiveRequests = 1
	manager.httpDomains[declaration.Domain] = binding

	request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	response := httptest.NewRecorder()
	manager.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected client capacity rejection, got %d", response.Code)
	}
}

func TestManagedReservationAllowsOwningManagedClient(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	clients := map[string]config.ManagedClientConfig{
		"managed-client": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client"},
			Configuration: config.ManagedConfiguration{
				Proxies: []config.ProxyConfig{{
					Name: "managed", Type: "tcp", Public: config.ProxyPublicConfig{Port: port},
				}},
			},
		},
	}
	if err := manager.ConfigureManagedReservations(clients); err != nil {
		t.Fatal(err)
	}
	manager.AttachAuthenticated(
		"managed-client",
		"managed-session",
		nil,
		authentication.Context{
			Mode:     authentication.ModeManaged,
			ClientID: "managed-client",
		},
		0,
	)

	result := manager.Sync(
		"managed-client",
		"managed-session",
		"request-one",
		SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("managed", port),
			},
		},
	)
	if result.Status != SyncStatusApplied {
		t.Fatalf("managed owner could not claim its reservation: %+v", result.Error)
	}
}

func TestManagedReservationRejectsHotReloadOverActiveSharedBinding(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveTCPAddress(t).Port)
	manager.Attach("shared-client", "shared-session", nil)
	result := manager.Sync(
		"shared-client",
		"shared-session",
		"request-one",
		SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("shared", port),
			},
		},
	)
	if result.Status != SyncStatusApplied {
		t.Fatalf("shared binding setup failed: %+v", result.Error)
	}

	err := manager.ConfigureManagedReservations(
		map[string]config.ManagedClientConfig{
			"managed-client": {
				Authentication: config.ClientAuthenticationConfig{ClientID: "managed-client"},
				Configuration: config.ManagedConfiguration{
					Proxies: []config.ProxyConfig{{
						Name: "managed", Type: "tcp", Public: config.ProxyPublicConfig{Port: port},
					}},
				},
			},
		},
	)
	if err == nil {
		t.Fatal("managed hot-reload reservation accepted an active shared binding")
	}
}

func TestTCPProxySyncReusesEndpointWhenProxyIsRenamed(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)

	ports, first := syncWithAvailablePorts(t, 1, reserveTCPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("old-name", ports[0]),
			},
		})
	})
	port := ports[0]
	if first.Status != SyncStatusApplied {
		t.Fatalf("initial proxy synchronization failed: %+v", first.Error)
	}
	originalEndpoint := manager.endpoints[port]

	second := manager.Sync(
		"client-one",
		"session-one",
		"request-two",
		SyncRequest{
			Revision: 2,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("new-name", port),
			},
		},
	)
	if second.Status != SyncStatusApplied {
		t.Fatalf("proxy rename failed: %+v", second.Error)
	}
	if manager.endpoints[port] != originalEndpoint {
		t.Fatal("proxy rename replaced the endpoint listener")
	}
	state := manager.clients["client-one"]
	if state.tcpProxies["old-name"] != nil {
		t.Fatal("old proxy binding was retained after rename")
	}
	if state.tcpProxies["new-name"] == nil ||
		manager.endpointBindings[port] != state.tcpProxies["new-name"] {
		t.Fatal("renamed proxy was not atomically bound to the existing endpoint")
	}
}

func TestTCPProxySyncSwapsExistingEndpoints(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)

	ports, initial := syncWithAvailablePorts(t, 2, reserveTCPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("first", ports[0]),
				tcpProxyDeclaration("second", ports[1]),
			},
		})
	})
	firstPort, secondPort := ports[0], ports[1]
	if initial.Status != SyncStatusApplied {
		t.Fatalf("initial proxy synchronization failed: %+v", initial.Error)
	}
	firstEndpoint := manager.endpoints[firstPort]
	secondEndpoint := manager.endpoints[secondPort]

	swapped := manager.Sync(
		"client-one",
		"session-one",
		"request-two",
		SyncRequest{
			Revision: 2,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("first", secondPort),
				tcpProxyDeclaration("second", firstPort),
			},
		},
	)
	if swapped.Status != SyncStatusApplied {
		t.Fatalf("proxy endpoint swap failed: %+v", swapped.Error)
	}
	if manager.endpoints[firstPort] != firstEndpoint ||
		manager.endpoints[secondPort] != secondEndpoint {
		t.Fatal("proxy endpoint swap replaced an existing listener")
	}
	state := manager.clients["client-one"]
	if state.tcpProxies["first"].endpoint != secondEndpoint ||
		state.tcpProxies["second"].endpoint != firstEndpoint {
		t.Fatal("proxy bindings were not atomically swapped")
	}
}

func TestTCPProxySyncKeepsOldStateWhenNewEndpointConflicts(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)

	ports, initial := syncWithAvailablePorts(t, 1, reserveTCPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("existing", ports[0]),
			},
		})
	})
	existingPort := ports[0]
	if initial.Status != SyncStatusApplied {
		t.Fatalf("initial proxy synchronization failed: %+v", initial.Error)
	}
	originalEndpoint := manager.endpoints[existingPort]
	occupiedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedListener.Close()
	occupiedPort := uint16(occupiedListener.Addr().(*net.TCPAddr).Port)

	rejected := manager.Sync(
		"client-one",
		"session-one",
		"request-two",
		SyncRequest{
			Revision: 2,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("existing", existingPort),
				tcpProxyDeclaration("conflicting", occupiedPort),
			},
		},
	)
	if rejected.Status != SyncStatusRejected ||
		rejected.Error == nil ||
		rejected.Error.Code != ErrorPortConflict {
		t.Fatalf("expected port conflict, got %+v", rejected)
	}
	state := manager.clients["client-one"]
	if state.revision != 1 ||
		len(state.tcpProxies) != 1 ||
		state.tcpProxies["existing"] == nil ||
		manager.endpoints[existingPort] != originalEndpoint {
		t.Fatal("rejected synchronization changed the previous proxy state")
	}
}

func TestProxySyncReportsInactiveSessionAsRetryable(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	result := manager.Sync(
		"missing-client",
		"missing-session",
		"request-one",
		SyncRequest{Revision: 1},
	)
	if result.Status != SyncStatusRejected ||
		result.Error == nil ||
		result.Error.Code != ErrorSessionInactive ||
		!result.Error.Retryable {
		t.Fatalf("expected retryable inactive session rejection, got %+v", result)
	}
}

func TestUDPProxySyncKeepsOldStateWhenNewEndpointConflicts(t *testing.T) {
	t.Parallel()

	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)
	ports, initial := syncWithAvailablePorts(t, 1, reserveUDPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				udpProxyDeclaration("existing", ports[0]),
			},
		})
	})
	existingPort := ports[0]
	if initial.Status != SyncStatusApplied {
		t.Fatalf("initial UDP synchronization failed: %+v", initial.Error)
	}
	originalEndpoint := manager.udpEndpoints[existingPort]
	occupiedConnection, err := net.ListenUDP("udp", &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedConnection.Close()
	occupiedPort := uint16(occupiedConnection.LocalAddr().(*net.UDPAddr).Port)

	rejected := manager.Sync(
		"client-one",
		"session-one",
		"request-two",
		SyncRequest{
			Revision: 2,
			Proxies: []protocol.ProxyDeclaration{
				udpProxyDeclaration("existing", existingPort),
				udpProxyDeclaration("conflicting", occupiedPort),
			},
		},
	)
	if rejected.Status != SyncStatusRejected ||
		rejected.Error == nil ||
		rejected.Error.Code != ErrorPortConflict {
		t.Fatalf("expected UDP port conflict, got %+v", rejected)
	}
	state := manager.clients["client-one"]
	if state.revision != 1 ||
		len(state.udpProxies) != 1 ||
		state.udpProxies["existing"] == nil ||
		manager.udpEndpoints[existingPort] != originalEndpoint {
		t.Fatal("rejected synchronization changed the previous UDP proxy state")
	}
}

func TestTCPAndUDPProxiesMayShareNumericPort(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.Attach("client-one", "session-one", nil)
	ports, result := syncWithAvailablePorts(t, 1, reserveTCPAndUDPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client-one", "session-one", "request-one", SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				tcpProxyDeclaration("tcp-service", ports[0]),
				udpProxyDeclaration("udp-service", ports[0]),
			},
		})
	})
	port := ports[0]
	if result.Status != SyncStatusApplied {
		t.Fatalf("TCP and UDP numeric port sharing failed: %+v", result.Error)
	}
	if manager.endpoints[port] == nil || manager.udpEndpoints[port] == nil {
		t.Fatal("TCP or UDP endpoint was not published")
	}
}

func TestUDPSuspensionPreservesBindingForOriginalSessionRecovery(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := uint16(reserveUDPAddress(t).Port)
	manager.Attach(
		"client-one",
		"session-one",
		control.NewWriter(&bytes.Buffer{}),
	)
	result := manager.Sync(
		"client-one",
		"session-one",
		"request-one",
		SyncRequest{
			Revision: 1,
			Proxies: []protocol.ProxyDeclaration{
				udpProxyDeclaration("udp-service", port),
			},
		},
	)
	if result.Status != SyncStatusApplied {
		t.Fatalf("UDP synchronization failed: %+v", result.Error)
	}
	manager.Activate("client-one", "session-one")
	binding := manager.clients["client-one"].udpProxies["udp-service"]

	manager.Suspend("client-one", "session-one")
	manager.Activate("client-one", "session-one")
	if _, err := binding.resolveTarget(); err != nil {
		t.Fatalf("reactivated UDP Binding did not resolve its original Session: %v", err)
	}
	binding.runtime.HandleDatagram(
		netip.MustParseAddrPort("192.0.2.1:40000"),
		[]byte("datagram"),
	)
	if associations := manager.SnapshotStats().UDP.Associations; associations != 1 {
		t.Fatalf("reactivated UDP Binding created %d associations, want 1", associations)
	}
}

func newTestTCPProxyManager(t testing.TB) *Registry {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	manager := New(
		ctx,
		logging.New("test"),
		"127.0.0.1",
		link.NewBroker(ctx),
		false,
		config.DefaultServer().Proxies.HTTP.HTTPConfig,
	)
	t.Cleanup(func() {
		cancel()
		manager.Close()
	})
	return manager
}

func tcpProxyDeclaration(name string, port uint16) protocol.ProxyDeclaration {
	return protocol.ProxyDeclaration{
		Name:       name,
		Type:       protocol.ProxyTypeTCP,
		RemotePort: port,
	}
}

func udpProxyDeclaration(name string, port uint16) protocol.ProxyDeclaration {
	return protocol.ProxyDeclaration{
		Name:       name,
		Type:       protocol.ProxyTypeUDP,
		RemotePort: port,
	}
}

func reserveTCPAddress(t *testing.T) *net.TCPAddr {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func reserveTCPPort(t *testing.T) uint16 {
	return uint16(reserveTCPAddress(t).Port)
}

func reserveUDPAddress(t *testing.T) *net.UDPAddr {
	t.Helper()
	connection, err := net.ListenUDP("udp", &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	address := connection.LocalAddr().(*net.UDPAddr)
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func reserveUDPPort(t *testing.T) uint16 {
	return uint16(reserveUDPAddress(t).Port)
}

func reserveTCPAndUDPPort(t *testing.T) uint16 {
	t.Helper()
	var lastErr error
	for range 8 {
		packet, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
		if err != nil {
			t.Fatal(err)
		}
		// Keep rejected UDP ports bound so the OS cannot select them again.
		defer packet.Close()
		address := packet.LocalAddr().(*net.UDPAddr)
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: address.IP, Port: address.Port})
		if err != nil {
			lastErr = err
			continue
		}
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
		return uint16(address.Port)
	}
	t.Fatalf("no loopback port available for both TCP and UDP: %v", lastErr)
	return 0
}

func syncWithAvailablePorts(
	t *testing.T,
	count int,
	reserve func(*testing.T) uint16,
	sync func([]uint16) SyncResult,
) ([]uint16, SyncResult) {
	t.Helper()
	const attempts = 8
	var result SyncResult
	for attempt := 0; attempt < attempts; attempt++ {
		ports := make([]uint16, count)
		reserved := make(map[uint16]struct{}, count)
		for index := range ports {
			for {
				port := reserve(t)
				if _, exists := reserved[port]; !exists {
					ports[index] = port
					reserved[port] = struct{}{}
					break
				}
			}
		}
		result = sync(ports)
		if result.Status == SyncStatusApplied || result.Error == nil || result.Error.Code != ErrorPortConflict {
			return ports, result
		}
	}
	t.Fatalf("test ports remained unavailable after %d attempts: %+v", attempts, result.Error)
	return nil, SyncResult{}
}

type endpointOwner struct {
	io.Writer
	closed bool
}

func (owner *endpointOwner) Close() error { owner.closed = true; return nil }

func TestTCPAdmissionAndFailedEndpointRetirement(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	owner := &endpointOwner{Writer: io.Discard}
	manager.Attach("client", "session", control.NewWriter(owner))
	ports, result := syncWithAvailablePorts(t, 2, reserveTCPPort, func(ports []uint16) SyncResult {
		return manager.Sync("client", "session", "first", SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{
			tcpProxyDeclaration("before", ports[0]), tcpProxyDeclaration("keep", ports[1]),
		}})
	})
	if result.Status != SyncStatusApplied {
		t.Fatal(result.Error)
	}
	original := manager.clients["client"].tcpProxies["before"]
	unaffected := manager.endpoints[ports[1]]
	request := SyncRequest{Revision: 2, Proxies: []protocol.ProxyDeclaration{
		tcpProxyDeclaration("after", ports[0]), tcpProxyDeclaration("keep", ports[1]),
	}}
	if result := manager.Sync("client", "session", "rename", request); result.Status != SyncStatusApplied {
		t.Fatal(result.Error)
	}
	manager.Activate("client", "session")
	if _, err := manager.admitTCPVisitor(original.endpoint, original, nil, nil); !errors.Is(err, errInactiveTCPBinding) {
		t.Fatalf("accepted visitor through retired binding: %v", err)
	}
	current := manager.clients["client"].tcpProxies["after"]
	cancelled := make(chan struct{})
	if _, err := manager.admitTCPVisitor(current.endpoint, current, func(string) { close(cancelled) }, nil); err != nil {
		t.Fatal(err)
	}
	current.endpoint.Close()
	manager.retireFailedTCPEndpoint(ports[0], current.endpoint)
	if !owner.closed {
		t.Fatal("permanent endpoint failure did not trigger registration recovery")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("failed endpoint retained pending visitor")
	}
	if manager.endpoints[ports[0]] != nil || manager.clients["client"].tcpProxies["after"] != nil ||
		manager.endpoints[ports[1]] != unaffected || manager.SnapshotStats().TCPProxies != 1 {
		t.Fatal("failed endpoint retirement affected the wrong resources")
	}
	request.Revision++
	if result := manager.Sync("client", "session", "replace", request); result.Status != SyncStatusApplied {
		t.Fatal(result.Error)
	}
	replacement := manager.endpoints[ports[0]]
	manager.retireFailedTCPEndpoint(ports[0], current.endpoint)
	if replacement == nil || replacement == current.endpoint || manager.endpoints[ports[0]] != replacement {
		t.Fatal("stale notification removed replacement endpoint")
	}
}

func TestFailedTCPMirrorEndpointRetiresAllMembers(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	port := reserveTCPPort(t)
	if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{Governed: []config.ProxyMirrorGroupConfig{{
		Name: "mirror", Type: protocol.ProxyTypeTCP, Public: mirrorPublic(port),
		PrimaryClientID: "first", ClientIDs: []string{"first", "second"},
	}}}); err != nil {
		t.Fatal(err)
	}
	request := SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{tcpProxyDeclaration("echo", port)}}
	for _, id := range []string{"first", "second"} {
		manager.AttachAuthenticated(id, id, nil, authentication.Context{Mode: authentication.ModeGoverned, ClientID: id}, 0)
		if result := manager.Sync(id, id, "first", request); result.Status != SyncStatusApplied {
			t.Fatal(result.Error)
		}
	}
	old := manager.tcpMirrorGroups[port]
	old.tcpEndpoint.Close()
	manager.retireFailedTCPEndpoint(port, old.tcpEndpoint)
	if stats := manager.SnapshotStats(); stats.TCPMirrorGroups != 1 || stats.TCPMirrorMembers != 0 || stats.TCPProxies != 0 {
		t.Fatalf("unexpected mirror counts: %+v", stats)
	}
	request.Revision++
	if result := manager.Sync("first", "first", "replace", request); result.Status != SyncStatusApplied {
		t.Fatal(result.Error)
	}
	manager.retireFailedTCPEndpoint(port, old.tcpEndpoint)
	if group := manager.tcpMirrorGroups[port]; group == old || group.tcpEndpoint == nil || len(group.tcpMembers) != 1 {
		t.Fatal("failed to preserve replacement mirror group")
	}
}

func TestFailedUDPEndpointRetiresOnlyCurrentGeneration(t *testing.T) {
	for _, mirror := range []bool{false, true} {
		manager := newTestTCPProxyManager(t)
		port := reserveUDPPort(t)
		if mirror {
			if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{Governed: []config.ProxyMirrorGroupConfig{{
				Name: "mirror", Type: protocol.ProxyTypeUDP, Public: mirrorPublic(port),
				PrimaryClientID: "client", ClientIDs: []string{"client"},
			}}}); err != nil {
				t.Fatal(err)
			}
		}
		owner := &endpointOwner{Writer: io.Discard}
		manager.AttachAuthenticated("client", "session", control.NewWriter(owner),
			authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client"}, 10)
		request := SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{udpProxyDeclaration("proxy", port)}}
		if result := manager.Sync("client", "session", "first", request); result.Status != SyncStatusApplied {
			t.Fatal(result.Error)
		}
		old := manager.udpEndpoints[port]
		old.Close()
		manager.retireFailedUDPEndpoint(port, old)
		if !owner.closed {
			t.Fatal("failed UDP endpoint did not trigger registration recovery")
		}
		if stats := manager.SnapshotStats(); stats.UDPProxies != 0 || stats.UDPMirrorMembers != 0 || stats.UDPEndpointFailures != 1 {
			t.Fatalf("unexpected retirement stats %+v", stats)
		}
		request.Revision++
		if result := manager.Sync("client", "session", "replace", request); result.Status != SyncStatusApplied {
			t.Fatal(result.Error)
		}
		manager.retireFailedUDPEndpoint(port, old)
		if replacement := manager.udpEndpoints[port]; replacement == nil || replacement == old || manager.SnapshotStats().UDPEndpointFailures != 1 {
			t.Fatal("stale callback retired a new UDP endpoint")
		}
	}
}
