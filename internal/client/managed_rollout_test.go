package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func TestPendingManagedConfigurationPreservesCandidateOnDuplicateOrConflict(t *testing.T) {
	logger := logging.New("test")
	session := &controlSession{logger: logger, hello: protocol.ServerHello{SessionID: "session"}}
	preparation := emptyManagedPreparation(t, 2)
	pending, err := session.prepareManagedConfiguration(t.Context(), preparation)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.close()
	session.pending = pending
	duplicate, err := session.prepareManagedConfiguration(t.Context(), preparation)
	if err != nil || duplicate != pending {
		t.Fatalf("duplicate preparation replaced the candidate: %v", err)
	}
	preparation.Revision++
	if _, err := session.prepareManagedConfiguration(t.Context(), preparation); !errors.Is(err, transport.ErrProtocol) {
		t.Fatalf("conflicting preparation error = %v", err)
	}
	if pending.forwards.context.Err() != nil || session.managedStatus.Revision != 0 {
		t.Fatal("preparation closed the candidate or published its revision")
	}
	session.pending = nil
	session.managedStatus = pending.status
	for _, revision := range []uint64{pending.status.Revision, pending.status.Revision - 1} {
		preparation.Revision = revision
		if _, err := session.prepareManagedConfiguration(t.Context(), preparation); !errors.Is(err, transport.ErrProtocol) {
			t.Fatalf("already applied revision %d: %v", revision, err)
		}
	}
}

func TestPendingManagedConfigurationActivationTransfersOwnership(t *testing.T) {
	logger := logging.New("test")
	original := []config.ProxyConfig{{Name: "original", Type: protocol.ProxyTypeTCP}}
	session := &controlSession{logger: logger, hello: protocol.ServerHello{SessionID: "session"}, proxies: original}
	current := newForwardManager(context.Background(), logger, "client", "session", nil, nil, nil)
	defer current.close()
	links := newLinkManager(context.Background(), logger, "client", original, "session", nil, nil)
	defer links.close()
	preparation := emptyManagedPreparation(t, 2)
	preparation.Proxies = []protocol.ManagedProxy{{
		Name: "replacement", Type: protocol.ProxyTypeTCP,
		LocalIP: "127.0.0.1", LocalPort: 8080, RemotePort: 18080,
	}}
	digest, err := protocol.ManagedConfigurationDigest(preparation.Proxies, preparation.Forwards)
	if err != nil {
		t.Fatal(err)
	}
	preparation.Digest = digest
	if _, err := session.prepareManagedConfiguration(t.Context(), preparation); !transport.IsPermanent(err) {
		t.Fatalf("unnegotiated managed Proxy was accepted: %v", err)
	}
	session.hello.Capabilities = []protocol.Capability{protocol.CapabilityTCP}
	pending, err := session.prepareManagedConfiguration(t.Context(), preparation)
	if err != nil {
		t.Fatal(err)
	}
	defer pending.close()
	activation := protocol.ManagedConfigActivate{Revision: preparation.Revision + 1, Digest: preparation.Digest}
	session.forwards, session.links = current, links
	next, err := pending.activate(session, activation)
	if !errors.Is(err, transport.ErrProtocol) || next != current || current.context.Err() != nil {
		t.Fatalf("mismatched activation changed the current runtime: %v", err)
	}
	if session.managedStatus.Revision != 0 {
		t.Fatal("mismatched activation published its revision")
	}
	if proxies := session.proxies; len(proxies) != 1 || proxies[0].Name != "original" {
		t.Fatal("mismatched activation replaced the proxy configuration")
	}
	candidate := pending.forwards
	activation.Revision = preparation.Revision
	if _, err := pending.activate(session, activation); !errors.Is(err, transport.ErrProtocol) {
		t.Fatalf("activation without a Forward result array: %v", err)
	}
	activation.Forwards = []protocol.ForwardResult{}
	next, err = pending.activate(session, activation)
	if err != nil {
		t.Fatal(err)
	}
	if next != candidate || pending.forwards != nil || current.context.Err() == nil || next.context.Err() != nil {
		t.Fatal("activation did not transfer ownership to the candidate")
	}
	defer next.close()
	pending.close()
	if next.context.Err() != nil {
		t.Fatal("candidate cleanup closed the transferred runtime")
	}
	if session.managedStatus != pending.status {
		t.Fatal("activation did not publish the prepared revision")
	}
	if proxies := session.proxies; len(proxies) != 1 || proxies[0].Name != "replacement" {
		t.Fatal("activation did not publish the prepared proxies")
	}
	if len(links.proxies) != 1 || links.proxies["replacement"].Type != protocol.ProxyTypeTCP {
		t.Fatal("activation did not replace Link authorization")
	}
}

func emptyManagedPreparation(t *testing.T, revision uint64) protocol.ManagedConfigPrepare {
	t.Helper()
	proxies := []protocol.ManagedProxy{}
	forwards := []protocol.ManagedForward{}
	digest, err := protocol.ManagedConfigurationDigest(proxies, forwards)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.ManagedConfigPrepare{Revision: revision, Digest: digest, Proxies: proxies, Forwards: forwards}
}

func TestPendingManagedActivationFailureReturnsRemainingRuntime(t *testing.T) {
	for _, validBindings := range []bool{false, true} {
		name := "invalid bindings preserve current"
		if validBindings {
			name = "listen failure leaves no active runtime"
		}
		t.Run(name, func(t *testing.T) {
			occupied, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer occupied.Close()
			logger := logging.New("test")
			session := &controlSession{logger: logger, hello: protocol.ServerHello{SessionID: "session"}}
			current := newForwardManager(context.Background(), logger, "client", "session", nil, nil, nil)
			defer current.close()
			candidate := newForwardManager(context.Background(), logger, "client", "session", nil, nil, []config.ForwardConfig{{
				Name: "database", Type: protocol.ForwardTypeTCP,
				Listen: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(occupied.Addr().(*net.TCPAddr).Port)},
			}})
			pending := &pendingManagedConfiguration{
				forwards: candidate,
				status:   protocol.ManagedConfigStatus{Revision: 2, Digest: "test-digest"},
			}
			defer pending.close()
			activation := protocol.ManagedConfigActivate{Revision: 2, Digest: "test-digest"}
			if validBindings {
				activation.Forwards = []protocol.ForwardResult{{
					Name: "database", Type: protocol.ForwardTypeTCP, BindingID: "binding", Active: true,
				}}
			}
			session.forwards = current
			next, err := pending.activate(session, activation)
			if err == nil {
				t.Fatal("invalid activation succeeded")
			}
			if validBindings {
				if next != nil || current.context.Err() == nil || candidate.context.Err() == nil {
					t.Fatal("listen failure did not close both runtimes and return nil")
				}
			} else if next != current || current.context.Err() != nil {
				t.Fatal("binding validation failure discarded the active runtime")
			}
			if session.managedStatus.Revision != 0 {
				t.Fatal("failed activation published a new revision")
			}
		})
	}
}

func TestManagedForwardWaitsForMatchingCommit(t *testing.T) {
	for _, scenario := range []string{"initial", "online", "mismatch", "conflicting activation"} {
		t.Run(scenario, func(t *testing.T) {
			probe, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			address := probe.Addr().(*net.TCPAddr)
			probe.Close()
			client, server := net.Pipe()
			defer server.Close()
			defer client.Close()
			if err := server.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			writer := control.NewWriter(client)
			logger := logging.New("test")
			configuration := config.DefaultClient()
			configuration.Authentication.ClientID = "client"
			service := NewService(logger, configuration)
			runSession := func() error {
				session := &controlSession{logger: logger, writer: writer, hello: protocol.ServerHello{SessionID: "session", ClientID: "client", ManagementMode: protocol.ManagementModeManaged, Capabilities: []protocol.Capability{protocol.CapabilityTCPForward}}}
				defer session.closeForwards()
				if scenario == "initial" {
					if err := session.receiveManagedConfiguration(t.Context(), client); err != nil {
						return err
					}
				}
				return service.runControlLoop(t.Context(), client, session, newHeartbeatState(time.Now()))
			}
			// Publish the result only after deferred cleanup has released the listener.
			result := make(chan error, 1)
			go func() { result <- runSession() }()
			expect := func(kind protocol.MessageType) {
				t.Helper()
				frame, err := protocol.ReadControl(server)
				if err != nil || frame.Type != kind {
					t.Fatalf("expected %s, got %s: %v", kind, frame.Type, err)
				}
			}
			prepare := emptyManagedPreparation(t, 2)
			prepare.Forwards = []protocol.ManagedForward{{
				Name: "db", Type: protocol.ForwardTypeTCP,
				ListenIP: "127.0.0.1", ListenPort: uint16(address.Port), TargetIP: "127.0.0.1", TargetPort: 5432,
			}}
			prepare.Digest, err = protocol.ManagedConfigurationDigest(prepare.Proxies, prepare.Forwards)
			if err != nil {
				t.Fatal(err)
			}
			activate := func(bindingID string) {
				t.Helper()
				if err := protocol.WriteControl(server, protocol.MessageManagedConfigActivate, protocol.ManagedConfigActivate{
					Revision: prepare.Revision, Digest: prepare.Digest,
					Forwards: []protocol.ForwardResult{{Name: "db", Type: protocol.ForwardTypeTCP, BindingID: bindingID, Active: true}},
				}); err != nil {
					t.Fatal(err)
				}
			}
			apply := func() {
				t.Helper()
				if err := protocol.WriteControl(server, protocol.MessageManagedConfigPrepare, prepare); err != nil {
					t.Fatal(err)
				}
				expect(protocol.MessageManagedConfigPrepared)
				activate("new")
				expect(protocol.MessageManagedConfigApplied)
			}
			apply()
			if scenario == "initial" {
				// The server observed a newer desired revision before publication.
				prepare.Revision++
				apply()
			} else if scenario == "online" {
				activate("new")
				expect(protocol.MessageManagedConfigApplied)
			}
			visitor, err := net.DialTimeout("tcp", address.String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer visitor.Close()
			status := protocol.ManagedConfigStatus{Revision: prepare.Revision, Digest: prepare.Digest}
			if scenario == "mismatch" {
				status.Revision++
			}
			if scenario == "conflicting activation" {
				activate("different")
			} else if err := protocol.WriteControl(server, protocol.MessageManagedConfigCommitted, status); err != nil {
				t.Fatal(err)
			}
			if scenario == "mismatch" || scenario == "conflicting activation" {
				if frame, err := protocol.ReadControl(server); err == nil {
					t.Fatalf("unexpected response to invalid transition: %s", frame.Type)
				}
				if err := <-result; !errors.Is(err, transport.ErrProtocol) {
					t.Fatalf("invalid transition error: %v", err)
				}
				assertTCPAddressAvailable(t, address.String())
				return
			}
			envelope, err := protocol.ReadControl(server)
			if err != nil {
				t.Fatal(err)
			}
			var request protocol.RequestForwardLink
			if err := protocol.DecodePayload(envelope, &request); err != nil {
				t.Fatal(err)
			}
			if envelope.Type != protocol.MessageRequestForwardLink || request.BindingID != "new" {
				t.Fatalf("unexpected first request: %s, binding %q", envelope.Type, request.BindingID)
			}
			server.Close()
			<-result
		})
	}
}

func TestManagedPreparationValidatesCombinedNames(t *testing.T) {
	prepare := emptyManagedPreparation(t, 1)
	prepare.Proxies = []protocol.ManagedProxy{{Name: "web", Type: protocol.ProxyTypeTCP, LocalIP: "127.0.0.1", LocalPort: 8080, RemotePort: 18080}}
	prepare.Forwards = []protocol.ManagedForward{{Name: "db", Type: protocol.ForwardTypeTCP, ListenIP: "127.0.0.1", ListenPort: 5432, TargetIP: "127.0.0.1", TargetPort: 5432}}
	validate := func() error {
		var err error
		prepare.Digest, err = protocol.ManagedConfigurationDigest(prepare.Proxies, prepare.Forwards)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = validateManagedPreparation(prepare)
		return err
	}
	if err := validate(); err != nil {
		t.Fatal(err)
	}
	prepare.Forwards[0].Name = "web"
	if err := validate(); !errors.Is(err, transport.ErrProtocol) {
		t.Fatalf("duplicate Proxy/Forward name: %v", err)
	}
}
