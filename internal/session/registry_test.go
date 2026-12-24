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

func TestClientRegistryRejectsNonIncreasingHeartbeatSequence(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	serverConnection, peerConnection := net.Pipe()
	defer serverConnection.Close()
	defer peerConnection.Close()

	registry.Register("client-one", "", "session-one", serverConnection, now)
	registry.Activate("client-one", "session-one", now)
	if heartbeatAccepted(registry, "client-one", "session-one", 0, now.Add(time.Second)) {
		t.Fatal("zero heartbeat sequence was accepted")
	}
	accepted, reactivated := registry.Heartbeat(
		"client-one",
		"session-one",
		1,
		now.Add(time.Second),
	)
	if !accepted || reactivated {
		t.Fatal("first heartbeat sequence was rejected")
	}
	if heartbeatAccepted(registry, "client-one", "session-one", 1, now.Add(2*time.Second)) {
		t.Fatal("duplicate heartbeat sequence was accepted")
	}
	if heartbeatAccepted(registry, "client-one", "session-one", 0, now.Add(2*time.Second)) {
		t.Fatal("regressed heartbeat sequence was accepted")
	}
	if !heartbeatAccepted(registry, "client-one", "session-one", 2, now.Add(3*time.Second)) {
		t.Fatal("increasing heartbeat sequence was rejected")
	}
	registry.Disconnect("client-one", "session-one", now.Add(4*time.Second))
	accepted, reactivated = registry.Heartbeat(
		"client-one",
		"session-one",
		3,
		now.Add(5*time.Second),
	)
	if !accepted || !reactivated {
		t.Fatal("suspended session heartbeat did not report reactivation")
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
	newConnection, newPeer := net.Pipe()
	defer newConnection.Close()
	defer newPeer.Close()

	registry.Register("client-one", "", "session-one", oldConnection, now)
	registry.Activate("client-one", "session-one", now)
	registry.Disconnect("client-one", "session-one", now.Add(time.Second))

	resumed, created, previousConnection, sessionError := registry.Register(
		"client-one",
		"session-one",
		"session-two",
		newConnection,
		now.Add(2*time.Second),
	)
	if sessionError != nil || !resumed || created {
		t.Fatalf(
			"resume failed: resumed=%t created=%t error=%v",
			resumed,
			created,
			sessionError,
		)
	}
	if previousConnection != oldConnection {
		t.Fatal("resume did not return the previous connection")
	}
	if !registry.Activate("client-one", "session-two", now.Add(2*time.Second)) {
		t.Fatal("resumed session was not activated")
	}

	// A delayed cleanup from the old handler must not suspend the new session.
	registry.Disconnect("client-one", "session-one", now.Add(3*time.Second))
	if !heartbeatAccepted(registry, "client-one", "session-two", 1, now.Add(4*time.Second)) {
		t.Fatal("new session was changed by stale cleanup")
	}
	registry.Disconnect("client-one", "session-two", now.Add(5*time.Second))
	_, _, _, sessionError = registry.Register("client-one", "session-one", "session-three", oldConnection, now.Add(6*time.Second))
	if sessionError == nil || sessionError.Code != protocol.SessionErrorResumeSessionMismatch || sessionError.Retryable {
		t.Fatalf("previous session ID remained recoverable: %#v", sessionError)
	}
}

func TestClientRegistryRejectsResumeWithDifferentAuthenticationContext(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	oldConnection, oldPeer := net.Pipe()
	defer oldConnection.Close()
	defer oldPeer.Close()
	newConnection, newPeer := net.Pipe()
	defer newConnection.Close()
	defer newPeer.Close()
	originalAuthentication := authentication.Context{
		Mode:         authentication.ModeGoverned,
		ClientID:     "client-one",
		CredentialID: authentication.Selector("original-authentication-token"),
		Generation:   1,
	}
	differentAuthentication := originalAuthentication
	differentAuthentication.Generation = 2

	registry.RegisterAuthenticated(
		"client-one", "", "session-one", oldConnection, now, originalAuthentication,
	)
	registry.Activate("client-one", "session-one", now)
	registry.Disconnect("client-one", "session-one", now.Add(time.Second))

	resumed, created, _, sessionError := registry.RegisterAuthenticated(
		"client-one",
		"session-one",
		"session-two",
		newConnection,
		now.Add(2*time.Second),
		differentAuthentication,
	)
	if resumed || created || sessionError == nil ||
		sessionError.Code != protocol.SessionErrorAuthenticationFailed {
		t.Fatalf(
			"authentication-changing resume result: resumed=%t created=%t error=%v",
			resumed,
			created,
			sessionError,
		)
	}

	resumed, created, _, sessionError = registry.RegisterAuthenticated(
		"client-one",
		"session-one",
		"session-three",
		newConnection,
		now.Add(3*time.Second),
		originalAuthentication,
	)
	if !resumed || created || sessionError != nil {
		t.Fatalf("original authentication could not resume: %v", sessionError)
	}
}

func TestClientRegistryEnforcesClientCapacity(t *testing.T) {
	registry := NewRegistryWithLimit(1)
	now := time.Now()
	firstConnection, firstPeer := net.Pipe()
	defer firstConnection.Close()
	defer firstPeer.Close()
	secondConnection, secondPeer := net.Pipe()
	defer secondConnection.Close()
	defer secondPeer.Close()

	_, created, _, sessionError := registry.Register(
		"client-one", "", "session-one", firstConnection, now,
	)
	if !created || sessionError != nil {
		t.Fatal("first client was not admitted")
	}
	_, _, _, sessionError = registry.Register(
		"client-two", "", "session-two", secondConnection, now,
	)
	if sessionError == nil ||
		sessionError.Code != protocol.SessionErrorServerCapacityReached ||
		!sessionError.Retryable {
		t.Fatalf("expected retryable server capacity error, got %#v", sessionError)
	}
}

func TestClientRegistryExpiresAfterRecoveryWindow(t *testing.T) {
	registry := NewRegistry()
	now := time.Now()
	serverConnection, peerConnection := net.Pipe()
	defer serverConnection.Close()
	defer peerConnection.Close()

	registry.Register("client-one", "", "session-one", serverConnection, now)
	registry.Activate("client-one", "session-one", now)
	suspendedClientIDs, expiredClients := registry.Sweep(
		now.Add(10*time.Second),
		10*time.Second,
	)
	if len(suspendedClientIDs) != 1 || len(expiredClients) != 0 {
		t.Fatalf(
			"unexpected suspension result: suspended=%v expired=%v",
			suspendedClientIDs,
			expiredClients,
		)
	}

	_, expiredClients = registry.Sweep(
		now.Add(70*time.Second),
		10*time.Second,
	)
	if len(expiredClients) != 1 || expiredClients[0].ClientID != "client-one" {
		t.Fatalf("unexpected expiration result: %#v", expiredClients)
	}
	if heartbeatAccepted(registry, "client-one", "session-one", 1, now.Add(71*time.Second)) {
		t.Fatal("expired client remained registered")
	}
}

func heartbeatAccepted(
	registry *Registry,
	clientID string,
	sessionID string,
	sequence uint64,
	now time.Time,
) bool {
	accepted, _ := registry.Heartbeat(clientID, sessionID, sequence, now)
	return accepted
}
