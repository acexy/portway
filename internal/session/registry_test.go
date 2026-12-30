package session

import (
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
)

func TestClientRegistryRegistrationConflicts(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	if _, created, _, err := registry.Register("client", "", "current", nil, now); !created || err != nil {
		t.Fatalf("initial registration failed: %v", err)
	}
	reject := func(resumeID string, expected protocol.SessionErrorCode) {
		t.Helper()
		resumed, created, _, err := registry.Register("client", resumeID, "other", nil, now)
		retryable := expected == protocol.SessionErrorClientIDRecoveryPending
		if resumed || created || err == nil || err.Code != expected || err.Retryable != retryable {
			t.Fatalf("resume ID %q: expected %s (retryable=%t), got %#v", resumeID, expected, retryable, err)
		}
	}

	reject("", protocol.SessionErrorClientIDRecoveryPending)
	reject("current", protocol.SessionErrorClientIDRecoveryPending)
	reject("different", protocol.SessionErrorClientIDAlreadyOnline)
	if heartbeatAccepted(registry, "client", "current", 1, now) {
		t.Fatal("initializing session accepted a heartbeat")
	}
	if suspended, expired := registry.Sweep(now.Add(time.Hour), 10*time.Second); len(suspended)+len(expired) != 0 {
		t.Fatal("new initializing session entered the heartbeat lifecycle")
	}

	if !registry.Activate("client", "current", now) {
		t.Fatal("initial session was not activated")
	}
	reject("", protocol.SessionErrorClientIDAlreadyOnline)
	reject("current", protocol.SessionErrorClientIDRecoveryPending)
	reject("different", protocol.SessionErrorClientIDAlreadyOnline)

	registry.Disconnect("client", "current", now)
	reject("", protocol.SessionErrorClientIDRecoveryPending)
	reject("different", protocol.SessionErrorResumeSessionMismatch)
}

func TestClientRegistryHeartbeatSequence(t *testing.T) {
	registry := NewRegistry()
	now := time.Unix(100, 0)
	registry.Register("client", "", "session", nil, now)
	registry.Activate("client", "session", now)
	for _, step := range []struct {
		sequence uint64
		accepted bool
	}{
		{0, false}, {2, true}, {2, false}, {1, false}, {3, true},
	} {
		now = now.Add(time.Second)
		accepted, reactivated := registry.Heartbeat("client", "session", step.sequence, now)
		if accepted != step.accepted || reactivated {
			t.Fatalf("sequence %d: accepted=%t reactivated=%t", step.sequence, accepted, reactivated)
		}
	}
	registry.Disconnect("client", "session", now)
	if ok, reactivated := registry.Heartbeat("client", "session", 4, now.Add(time.Second)); !ok || !reactivated {
		t.Fatal("suspended session did not reactivate")
	}
}

func TestClientRegistryRevokesOnlyMatchingAuthenticationGeneration(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	snapshot, err := authentication.NewSnapshot([]authentication.Record{
		{Context: authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client-one"}, Token: "test-one"},
		{Context: authentication.Context{Mode: authentication.ModeGoverned, ClientID: "client-two"}, Token: "test-two"},
	})
	if err != nil {
		t.Fatal(err)
	}
	store := authentication.NewStore(snapshot)
	var first authentication.Context
	for _, identity := range store.Load().Contexts() {
		if identity.ClientID == "client-one" {
			first = identity
		}
		id := "session-" + identity.ClientID
		registry.RegisterAuthenticated(identity.ClientID, "", id, nil, now, identity)
		registry.Activate(identity.ClientID, id, now)
	}
	store.ReplaceRevoking(snapshot, []authentication.Context{first})
	revoked := registry.RevokeStale(store.Load())
	if len(revoked) != 1 || revoked[0].ClientID != "client-one" {
		t.Fatalf("unexpected revoked sessions: %#v", revoked)
	}
	if !heartbeatAccepted(registry, "client-two", "session-client-two", 1, now.Add(time.Second)) {
		t.Fatal("unrelated session was revoked")
	}
}

func TestClientRegistryResumesSuspendedClient(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	oldConnection, oldPeer := net.Pipe()
	defer oldConnection.Close()
	defer oldPeer.Close()

	registry.Register("client", "", "old", oldConnection, now)
	registry.Activate("client", "old", now)
	registry.Disconnect("client", "old", now)
	resumed, created, previous, err := registry.Register("client", "old", "new", nil, now)
	if err != nil || !resumed || created || previous != oldConnection {
		t.Fatalf("resume: resumed=%t created=%t returned old connection=%t err=%v", resumed, created, previous == oldConnection, err)
	}
	if !registry.Activate("client", "new", now) {
		t.Fatal("resumed session was not activated")
	}
	registry.Disconnect("client", "old", now)
	if accepted, reactivated := registry.Heartbeat("client", "new", 1, now.Add(time.Second)); !accepted || reactivated {
		t.Fatal("stale cleanup changed the new session")
	}
}

func TestClientRegistryRejectsResumeWithDifferentAuthenticationContext(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	originalAuthentication := authentication.Context{
		Mode:         authentication.ModeGoverned,
		ClientID:     "client-one",
		CredentialID: authentication.Selector("original-authentication-token"),
		Generation:   1,
	}
	differentAuthentication := originalAuthentication
	differentAuthentication.Generation = 2

	registry.RegisterAuthenticated("client-one", "", "old", nil, now, originalAuthentication)
	registry.Activate("client-one", "old", now)
	registry.Disconnect("client-one", "old", now)
	resumed, created, _, err := registry.RegisterAuthenticated("client-one", "old", "new", nil, now, differentAuthentication)
	if resumed || created || err == nil || err.Code != protocol.SessionErrorAuthenticationFailed {
		t.Fatalf("changed credentials: resumed=%t created=%t err=%v", resumed, created, err)
	}
	resumed, created, _, err = registry.RegisterAuthenticated("client-one", "old", "new", nil, now, originalAuthentication)
	if !resumed || created || err != nil {
		t.Fatalf("original authentication could not resume: %v", err)
	}
}

func TestClientRegistryEnforcesClientCapacity(t *testing.T) {
	registry := NewRegistryWithLimit(1)
	now := time.Now()
	if _, created, _, err := registry.Register("first", "", "one", nil, now); !created || err != nil {
		t.Fatal("first client was not admitted")
	}
	_, _, _, err := registry.Register("second", "", "two", nil, now)
	if err == nil || err.Code != protocol.SessionErrorServerCapacityReached || !err.Retryable {
		t.Fatalf("expected retryable server capacity error, got %#v", err)
	}
}

func TestClientRegistryExpiresAfterRecoveryWindow(t *testing.T) {
	const timeout = 10 * time.Second
	registry := NewRegistry()
	now := time.Unix(100, 0)
	connection, peer := net.Pipe()
	defer connection.Close()
	defer peer.Close()
	registry.Register("client", "", "session", connection, now)
	registry.Activate("client", "session", now)
	suspended, expired := registry.Sweep(now.Add(timeout), timeout)
	if len(suspended) != 1 || suspended[0].SessionID != "session" || len(expired) != 0 {
		t.Fatalf("unexpected suspension: suspended=%v expired=%v", suspended, expired)
	}
	deadline := now.Add(timeout + RecoveryWindow)
	_, expired = registry.Sweep(deadline, timeout)
	if len(expired) != 1 || expired[0].ClientID != "client" || expired[0].Connection != connection {
		t.Fatalf("unexpected expiration: %#v", expired)
	}
	if heartbeatAccepted(registry, "client", "session", 1, deadline) {
		t.Fatal("expired client remained registered")
	}
}

func heartbeatAccepted(registry *Registry, clientID, sessionID string, sequence uint64, now time.Time) bool {
	accepted, _ := registry.Heartbeat(clientID, sessionID, sequence, now)
	return accepted
}
