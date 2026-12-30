package server

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

type managedSession struct {
	capabilities      []protocol.Capability
	advertised        []protocol.Capability
	effectiveRevision atomic.Uint64
	rolling           atomic.Bool
	done              chan struct{}
	sessionID         string
	connection        net.Conn
	writer            *control.Writer
	pending           atomic.Pointer[managedStatusWait]
	mutex             sync.Mutex
	authentication    authentication.Context
}

// One online rollout owns the session. The control reader may deliver only
// one reply to its current step, even if it arrives before Write returns.
type managedStatusWait struct {
	messageType protocol.MessageType
	received    chan protocol.ManagedConfigStatus
}

// managedCoordinator owns the online managed-session index and status delivery.
type managedCoordinator struct {
	mutex    sync.RWMutex
	sessions map[string]*managedSession
}

func newManagedCoordinator() *managedCoordinator {
	return &managedCoordinator{sessions: make(map[string]*managedSession)}
}

func (coordinator *managedCoordinator) register(
	clientID string,
	session *managedSession,
) {
	coordinator.mutex.Lock()
	if previous := coordinator.sessions[clientID]; previous != nil && previous != session {
		close(previous.done)
	}
	coordinator.sessions[clientID] = session
	coordinator.mutex.Unlock()
}

func (coordinator *managedCoordinator) unregister(clientID string, sessionID string) {
	coordinator.mutex.Lock()
	current := coordinator.sessions[clientID]
	if current != nil && current.sessionID == sessionID {
		delete(coordinator.sessions, clientID)
		close(current.done)
	}
	coordinator.mutex.Unlock()
}

func (coordinator *managedCoordinator) get(clientID string) *managedSession {
	coordinator.mutex.RLock()
	defer coordinator.mutex.RUnlock()
	return coordinator.sessions[clientID]
}

func (coordinator *managedCoordinator) publish(
	clientID string,
	sessionID string,
	messageType protocol.MessageType,
	status protocol.ManagedConfigStatus,
) bool {
	coordinator.mutex.RLock()
	defer coordinator.mutex.RUnlock()
	current := coordinator.sessions[clientID]
	if current == nil || current.sessionID != sessionID {
		return false
	}
	pending := current.pending.Load()
	if pending == nil || pending.messageType != messageType || !current.pending.CompareAndSwap(pending, nil) {
		return false
	}
	pending.received <- status
	return true
}
