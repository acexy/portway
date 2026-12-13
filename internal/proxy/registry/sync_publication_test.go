package registry

import (
	"net"
	"reflect"
	"testing"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
)

func TestRolloutAndSuspensionRequireIndependentRecovery(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.Attach("client", "session", nil)
	manager.Activate("client", "session")
	manager.Deactivate("client", "session")
	manager.Suspend("client", "session")
	manager.CompleteRollout("client", "session")
	if manager.Active("client", "session") {
		t.Fatal("commit reopened a suspended session")
	}
	manager.Activate("client", "session")
	if !manager.Active("client", "session") {
		t.Fatal("heartbeat did not restore the committed session")
	}
}

func TestManagedHTTPPoolFollowsLocalTarget(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.httpEnabled = true
	manager.AttachAuthenticated("client", "session", nil, authentication.Context{Mode: authentication.ModeManaged}, 0)
	request := SyncRequest{
		Revision: 1,
		Proxies: []protocol.ProxyDeclaration{
			{Name: "web", Type: protocol.ProxyTypeHTTP, Domain: "app.example.com"},
			{Name: "stable", Type: protocol.ProxyTypeHTTP, Domain: "stable.example.com"},
		},
		ManagedHTTPTargets: map[string]config.EndpointConfig{
			"web":    {IP: "127.0.0.1", Port: 8080},
			"stable": {IP: "127.0.0.1", Port: 7070},
		},
	}
	apply := func(id string) {
		t.Helper()
		if result := manager.Sync("client", "session", id, request); result.Status != SyncStatusApplied {
			t.Fatalf("sync rejected: %+v", result.Error)
		}
	}
	apply("first")
	web := manager.httpDomains["app.example.com"]
	stable := manager.httpDomains["stable.example.com"]
	request.Revision++
	request.ManagedHTTPTargets["web"] = config.EndpointConfig{IP: "127.0.0.1", Port: 9090}
	apply("second")
	if manager.httpDomains["app.example.com"].runtime == web.runtime {
		t.Fatal("changed local target retained the old pool")
	}
	if manager.httpDomains["stable.example.com"] != stable {
		t.Fatal("unrelated domain lost its pool")
	}
	request.ManagedHTTPTargets["web"] = config.EndpointConfig{IP: "127.0.0.2", Port: 9090}
	if result := manager.Sync("client", "session", "second", request); result.Status != SyncStatusRejected {
		t.Fatal("changed target replayed an earlier result")
	}
}

func TestPortOwnershipFailureReleasesHTTPPreparation(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.Attach("client", "session", nil)
	binding, err := manager.newHTTPBinding("client", "session", protocol.ProxyDeclaration{
		Name: "web", Type: protocol.ProxyTypeHTTP, Domain: "example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	existing, err := manager.newHTTPBinding("client", "session", protocol.ProxyDeclaration{
		Name: "existing", Type: protocol.ProxyTypeHTTP, Domain: "existing.test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer existing.close()
	// Observe the actual pool registrations without expanding the runtime API
	// solely for a cross-package rollback assertion. No pool mutations run here.
	poolCount := func() int { return reflect.ValueOf(manager.httpConnectionLimiter).Elem().FieldByName("pools").Len() }
	if poolCount() != 2 {
		t.Fatal("HTTP preparation did not register its transport")
	}
	result := manager.commitSync(syncCommitPreparation{
		clientID: "client", sessionID: "session", request: SyncRequest{Revision: 1},
		reusableEndpoints: map[uint16]*proxytcp.Endpoint{12345: {}},
		resources: &syncCandidateResources{
			nextHTTPProxies:     map[string]*httpProxyBinding{"web": binding, "existing": existing},
			existingHTTPProxies: map[string]*httpProxyBinding{"existing": existing},
		},
	}, nil)
	if result.Status != SyncStatusRejected {
		t.Fatal("changed port owner was accepted")
	}
	if poolCount() != 1 {
		t.Fatal("rollback retained a candidate transport or closed the reused transport")
	}
}

func TestEndpointPreparationFailureReleasesPreparedTCPListener(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.Attach("client", "session", nil)
	occupied, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	tcpAddress := reserveTCPAddress(t)
	result := manager.Sync("client", "session", "request", SyncRequest{
		Revision: 1,
		Proxies: []protocol.ProxyDeclaration{
			tcpProxyDeclaration("tcp", uint16(tcpAddress.Port)),
			udpProxyDeclaration("udp", uint16(occupied.LocalAddr().(*net.UDPAddr).Port)),
		},
	})
	if result.Status != SyncStatusRejected || result.Error == nil || result.Error.ProxyName != "udp" {
		t.Fatalf("expected UDP preparation rejection, got %+v", result)
	}
	listener, err := net.ListenTCP("tcp", tcpAddress)
	if err != nil {
		t.Fatalf("failed preparation retained the earlier TCP listener: %v", err)
	}
	listener.Close()
}

func TestCoordinatedSyncPreparesBeforePublicationAndRollsBack(t *testing.T) {
	manager := newTestTCPProxyManager(t)
	manager.Attach("client", "session", nil)
	port := uint16(reserveTCPAddress(t).Port)
	request := SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{tcpProxyDeclaration("tcp", port)}}
	called := false
	result := manager.SyncCoordinated("client", "session", "request", request, func(publish func() bool) bool {
		called = true
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(port)})
		if err == nil {
			listener.Close()
			t.Error("listener preparation ran inside publication callback")
		}
		return false
	})
	if !called || result.Status != SyncStatusRejected {
		t.Fatal("companion rejection was ignored")
	}
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: int(port)})
	if err != nil {
		t.Fatalf("rollback retained listener: %v", err)
	}
	listener.Close()
	result = manager.SyncCoordinated("client", "session", "request", request, func(publish func() bool) bool { return publish() })
	if result.Status != SyncStatusApplied {
		t.Fatalf("rollback poisoned the next transaction: %+v", result.Error)
	}
}

func TestNewEndpointRechecksMirrorMembershipAtCommit(t *testing.T) {
	for _, kind := range []protocol.ProxyType{protocol.ProxyTypeTCP, protocol.ProxyTypeUDP} {
		t.Run(string(kind), func(t *testing.T) {
			manager := newTestTCPProxyManager(t)
			manager.Attach("client", "session", nil)
			reservePort := reserveTCPPort
			if kind == protocol.ProxyTypeUDP {
				reservePort = reserveUDPPort
			}
			port := reservePort(t)
			declaration := protocol.ProxyDeclaration{Name: "test", Type: kind, RemotePort: port}
			plan := syncCommitPreparation{
				clientID: "client", sessionID: "session", requestID: "request",
				request: SyncRequest{Revision: 1, Proxies: []protocol.ProxyDeclaration{declaration}},
			}
			if result := manager.snapshotSync(&plan, false, nil); result != nil {
				t.Fatalf("snapshot: %+v", result.Error)
			}
			defer plan.resources.rollback()
			if result := manager.prepareSyncEndpoints(&plan); result != nil {
				t.Fatalf("listen: %+v", result.Error)
			}
			if result := manager.prepareBindings(&plan); result != nil {
				t.Fatalf("prepare: %+v", result.Error)
			}
			// Simulate a policy reload while the candidate is outside Registry locks.
			if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{Managed: []config.ProxyMirrorGroupConfig{{
				Name: "reserved", Type: kind, Public: mirrorPublic(port), PrimaryClientID: "a", ClientIDs: []string{"a", "b"},
			}}}); err != nil {
				t.Fatal(err)
			}
			result := manager.commitSync(plan, nil)
			if result.Status != SyncStatusRejected || result.Error == nil || result.Error.Code != ErrorMirrorMemberNotAllowed {
				t.Fatalf("stale mirror policy accepted: %+v", result)
			}
			if err := manager.ConfigureMirrorGroups(config.ProxyMirrorConfig{}); err != nil {
				t.Fatal(err)
			}
			if retry := manager.Sync("client", "session", "retry", plan.request); retry.Status != SyncStatusApplied {
				t.Fatalf("rollback retained the port or revision: %+v", retry.Error)
			}
		})
	}
}
