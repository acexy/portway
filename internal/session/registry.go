// Package session owns authenticated client session state and recovery.
package session

import (
	"net"
	"sync"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
)

// RecoveryWindow bounds one suspension, including failed resumed initialization.
const RecoveryWindow = time.Minute

type clientRecord struct {
	clientID              string
	sessionID             string
	previousSessionID     string
	state                 state
	connection            net.Conn
	lastHeartbeatAt       time.Time
	lastHeartbeatSequence uint64
	suspendedAt           time.Time
	authentication        authentication.Context
}

// ExpiredClient transfers cleanup to the owner after expiry or revocation.
type ExpiredClient struct {
	ClientID   string
	SessionID  string
	Connection net.Conn
}

// Client identifies one current client session.
type Client struct {
	ClientID  string
	SessionID string
}

// Stats is a low-cardinality snapshot of session lifecycle state.
type Stats struct {
	Initializing int
	Active       int
	Suspended    int
}

// SnapshotStats returns aggregate session counts without exposing client identities.
func (registry *Registry) SnapshotStats() Stats {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	var stats Stats
	for _, record := range registry.clients {
		switch record.state {
		case stateInitializing:
			stats.Initializing++
		case stateActive:
			stats.Active++
		case stateSuspended:
			stats.Suspended++
		}
	}
	return stats
}

// Registry owns the current session record for every ClientID.
type Registry struct {
	mutex      sync.Mutex
	clients    map[string]*clientRecord
	maxClients int
}

// NewRegistry creates an empty session registry.
func NewRegistry() *Registry {
	return NewRegistryWithLimit(0)
}

// NewRegistryWithLimit creates a registry with an optional hard client limit.
// A non-positive limit preserves the unbounded behavior used by focused unit tests.
func NewRegistryWithLimit(maxClients int) *Registry {
	return &Registry{
		clients:    make(map[string]*clientRecord),
		maxClients: maxClients,
	}
}

func (registry *Registry) Register(
	clientID string,
	resumeSessionID string,
	sessionID string,
	connection net.Conn,
	now time.Time,
) (resumed bool, created bool, previousConnection net.Conn, sessionError *protocol.SessionError) {
	return registry.RegisterAuthenticated(
		clientID,
		resumeSessionID,
		sessionID,
		connection,
		now,
		authentication.Context{Mode: authentication.ModeShared},
	)
}

// RegisterAuthenticated registers a Session and binds its transport authentication record.
func (registry *Registry) RegisterAuthenticated(
	clientID string,
	resumeSessionID string,
	sessionID string,
	connection net.Conn,
	now time.Time,
	authenticationContext authentication.Context,
) (resumed bool, created bool, previousConnection net.Conn, sessionError *protocol.SessionError) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	record, exists := registry.clients[clientID]
	if !exists {
		if resumeSessionID != "" {
			return false, false, nil, &protocol.SessionError{
				Code:      protocol.SessionErrorSessionExpired,
				Message:   "recoverable client session no longer exists",
				Retryable: true,
			}
		}
		if registry.maxClients > 0 && len(registry.clients) >= registry.maxClients {
			return false, false, nil, &protocol.SessionError{
				Code:      protocol.SessionErrorServerCapacityReached,
				Message:   "server control session capacity reached",
				Retryable: true,
			}
		}
		registry.clients[clientID] = &clientRecord{
			clientID:        clientID,
			sessionID:       sessionID,
			state:           stateInitializing,
			connection:      connection,
			lastHeartbeatAt: now,
			authentication:  authenticationContext,
		}
		return false, true, nil, nil
	}
	if record.authentication != authenticationContext {
		return false, false, nil, &protocol.SessionError{
			Code:      protocol.SessionErrorAuthenticationFailed,
			Message:   "authentication failed",
			Retryable: false,
		}
	}
	if resumeSessionID != "" && !record.suspendedAt.IsZero() && now.Sub(record.suspendedAt) >= RecoveryWindow {
		return false, false, nil, &protocol.SessionError{
			Code: protocol.SessionErrorSessionExpired, Message: "client session recovery window expired", Retryable: true,
		}
	}

	if record.state == stateInitializing {
		if resumeSessionID == "" ||
			resumeSessionID == record.sessionID ||
			resumeSessionID == record.previousSessionID {
			return false, false, nil, &protocol.SessionError{
				Code:      protocol.SessionErrorClientIDRecoveryPending,
				Message:   "client session initialization is still in progress",
				Retryable: true,
			}
		}
		return false, false, nil, &protocol.SessionError{
			Code:      protocol.SessionErrorClientIDAlreadyOnline,
			Message:   "client ID is already online",
			Retryable: false,
		}
	}
	if record.state == stateActive {
		if resumeSessionID != "" && resumeSessionID == record.sessionID {
			return false, false, nil, &protocol.SessionError{
				Code:      protocol.SessionErrorClientIDRecoveryPending,
				Message:   "client session is still active and waiting to become recoverable",
				Retryable: true,
			}
		}
		return false, false, nil, &protocol.SessionError{
			Code:      protocol.SessionErrorClientIDAlreadyOnline,
			Message:   "client ID is already online",
			Retryable: false,
		}
	}
	if resumeSessionID == "" {
		return false, false, nil, &protocol.SessionError{
			Code:      protocol.SessionErrorClientIDRecoveryPending,
			Message:   "client ID is waiting for its recovery window to expire",
			Retryable: true,
		}
	}
	if resumeSessionID != record.sessionID && resumeSessionID != record.previousSessionID {
		return false, false, nil, &protocol.SessionError{
			Code:      protocol.SessionErrorResumeSessionMismatch,
			Message:   "resume session ID does not match the suspended client",
			Retryable: false,
		}
	}

	previousConnection = record.connection
	// Keep the identity actually known to this client until initialization is
	// acknowledged by activation; a ServerHello may be lost repeatedly.
	record.previousSessionID = resumeSessionID
	record.sessionID = sessionID
	record.state = stateInitializing
	record.connection = connection
	record.lastHeartbeatAt = now
	record.lastHeartbeatSequence = 0
	record.authentication = authenticationContext
	return true, false, previousConnection, nil
}

func (record *clientRecord) canActivate(sessionID string, now time.Time) bool {
	return record != nil && record.sessionID == sessionID && record.state == stateInitializing &&
		(record.suspendedAt.IsZero() || now.Sub(record.suspendedAt) < RecoveryWindow)
}

// CanActivate checks ownership before a Managed commit without resetting recovery.
// Activate must recheck the same conditions after the potentially blocking write.
func (registry *Registry) CanActivate(clientID, sessionID string, now time.Time) bool {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()
	return registry.clients[clientID].canActivate(sessionID, now)
}

// Activate publishes a fully initialized Session as active.
func (registry *Registry) Activate(clientID string, sessionID string, now time.Time) bool {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	record := registry.clients[clientID]
	if !record.canActivate(sessionID, now) {
		return false
	}
	record.state = stateActive
	record.previousSessionID = ""
	record.lastHeartbeatAt = now
	record.lastHeartbeatSequence = 0
	record.suspendedAt = time.Time{}
	return true
}

// RevokeStale revalidates individual identities against the published snapshot.
// A shared credential can remain current while one of its client IDs is reserved.
func (registry *Registry) RevokeStale(current *authentication.Snapshot) []ExpiredClient {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	var revoked []ExpiredClient
	for clientID, record := range registry.clients {
		if current.AuthorizesClient(record.authentication, clientID) {
			continue
		}
		revoked = append(revoked, ExpiredClient{
			ClientID:   clientID,
			SessionID:  record.sessionID,
			Connection: record.connection,
		})
		delete(registry.clients, clientID)
	}
	return revoked
}

func (registry *Registry) Heartbeat(
	clientID string,
	sessionID string,
	sequence uint64,
	now time.Time,
) (accepted bool, reactivated bool) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	record, exists := registry.clients[clientID]
	if !exists || record.sessionID != sessionID ||
		record.state == stateInitializing ||
		sequence == 0 || sequence <= record.lastHeartbeatSequence {
		return false, false
	}
	if record.state == stateSuspended && now.Sub(record.suspendedAt) >= RecoveryWindow {
		return false, false
	}
	reactivated = record.state == stateSuspended
	record.state = stateActive
	record.lastHeartbeatAt = now
	record.lastHeartbeatSequence = sequence
	record.suspendedAt = time.Time{}
	return true, reactivated
}

// Active reports whether the specified Session is currently active.
func (registry *Registry) Active(clientID string, sessionID string) bool {
	return registry.ActiveForStream(clientID, sessionID, nil)
}

// ActiveForStream also checks the server-owned control stream when the data
// stream belongs to a multiplexed connection.
func (registry *Registry) ActiveForStream(clientID, sessionID string, parentControl net.Conn) bool {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	record, exists := registry.clients[clientID]
	return exists && record.sessionID == sessionID && record.state == stateActive &&
		(parentControl == nil || record.connection == parentControl)
}

func (registry *Registry) Disconnect(clientID string, sessionID string, now time.Time) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	record, exists := registry.clients[clientID]
	if !exists || record.sessionID != sessionID {
		return
	}
	if record.state != stateSuspended {
		record.state = stateSuspended
		if record.suspendedAt.IsZero() {
			record.suspendedAt = now
		}
	}
}

func (registry *Registry) Remove(clientID string, sessionID string) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	record, exists := registry.clients[clientID]
	if exists && record.sessionID == sessionID {
		delete(registry.clients, clientID)
	}
}

func (registry *Registry) Sweep(
	now time.Time,
	heartbeatTimeout time.Duration,
) (suspendedClients []Client, expiredClients []ExpiredClient) {
	registry.mutex.Lock()
	defer registry.mutex.Unlock()

	for clientID, record := range registry.clients {
		if record.state == stateActive && now.Sub(record.lastHeartbeatAt) >= heartbeatTimeout {
			record.state = stateSuspended
			record.suspendedAt = now
			suspendedClients = append(suspendedClients, Client{
				ClientID:  clientID,
				SessionID: record.sessionID,
			})
			continue
		}
		if !record.suspendedAt.IsZero() && now.Sub(record.suspendedAt) >= RecoveryWindow {
			delete(registry.clients, clientID)
			expiredClients = append(expiredClients, ExpiredClient{
				ClientID:   clientID,
				SessionID:  record.sessionID,
				Connection: record.connection,
			})
		}
	}
	return suspendedClients, expiredClients
}
