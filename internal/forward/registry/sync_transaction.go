package registry

import (
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

// SyncTransaction owns a prepared Forward generation. Commit revalidates the
// observed generation under the Registry publication barrier; Rollback only
// discards the unpublished candidate. Both operations are idempotent.
type SyncTransaction struct {
	registry  *Registry
	session   sessionKey
	next      *bindingSet
	previous  *bindingSet
	results   []protocol.ForwardResult
	retire    func()
	udpConfig *config.UDPConfig
}

// BeginSync validates and prepares a complete Forward generation without
// changing the currently published Bindings.
func (registry *Registry) BeginSync(
	clientID string,
	sessionID string,
	writer *control.Writer,
	authenticationContext authentication.Context,
	maxActiveLinks int,
	declarations []protocol.ForwardDeclaration,
) (*SyncTransaction, *SyncError) {
	if validationError := registry.Validate(authenticationContext, declarations); validationError != nil {
		return nil, validationError
	}

	registry.mutex.Lock()
	if registry.closed {
		registry.mutex.Unlock()
		return nil, newSyncError(protocol.ForwardErrorSessionInactive, "", "Forward Registry is closed")
	}

	key := sessionKey{clientID: clientID, sessionID: sessionID}
	previous := registry.sessions[key]
	if previous == nil {
		// Reserve ownership before preparation so Remove also invalidates empty sessions.
		previous = &bindingSet{}
		registry.sessions[key] = previous
	}
	transaction := &SyncTransaction{
		registry: registry,
		session:  key,
		next:     &bindingSet{bindings: make(map[string]*binding, len(declarations))},
		previous: previous,
		results:  make([]protocol.ForwardResult, 0, len(declarations)),
	}
	for _, declaration := range declarations {
		bindingID, err := control.NewID()
		if err != nil {
			registry.mutex.Unlock()
			transaction.registry = nil
			return nil, newSyncError(
				protocol.ForwardErrorInvalidRequest,
				declaration.Name,
				"generate Forward Binding",
			)
		}
		_, active := registry.policy(authenticationContext, declaration)
		current := &binding{
			clientID: clientID, sessionID: sessionID, bindingID: bindingID,
			declaration: declaration, writer: writer,
			authentication: authenticationContext, maxActiveLinks: maxActiveLinks, active: active,
		}
		transaction.next.bindings[declaration.Name] = current
		result := protocol.ForwardResult{
			Name: declaration.Name, Type: declaration.Type, BindingID: bindingID, Active: active,
		}
		if declaration.Type == protocol.ForwardTypeUDP {
			if transaction.udpConfig == nil {
				configuration := registry.udpConfig()
				transaction.udpConfig = &configuration
			}
			result.UDP = config.ForwardUDPProtocolConfig(*transaction.udpConfig)
		}
		transaction.results = append(transaction.results, result)
	}
	registry.mutex.Unlock()
	return transaction, nil
}

// Results returns an immutable wire array, including when there are no Forwards.
func (transaction *SyncTransaction) Results() []protocol.ForwardResult {
	if transaction == nil {
		return []protocol.ForwardResult{}
	}
	return transaction.results
}

// Commit atomically publishes the prepared Forward generation if the observed
// Session generation and current policy still match.
func (transaction *SyncTransaction) Commit() bool {
	defer transaction.Retire()
	return transaction.CommitWith(nil)
}

// CommitWith atomically publishes the prepared Forward generation around an
// optional companion publication. The companion runs only after the Forward
// generation and policy have been revalidated; while it runs, concurrent
// Forward removal or policy publication cannot invalidate the transaction.
// The companion must publish prepared memory state only. Call Retire after
// releasing all publication locks, including the companion's outer barrier.
func (transaction *SyncTransaction) CommitWith(companion func() bool) bool {
	if transaction == nil || transaction.registry == nil {
		return false
	}
	registry := transaction.registry
	registry.mutex.Lock()
	if registry.closed || !transaction.matchesPreviousLocked() ||
		(transaction.udpConfig != nil && *transaction.udpConfig != registry.udpConfig()) {
		transaction.registry = nil
		registry.mutex.Unlock()
		return false
	}
	for _, current := range transaction.next.bindings {
		configured, active := registry.policy(current.authentication, current.declaration)
		if !configured || active != current.active {
			transaction.registry = nil
			registry.mutex.Unlock()
			return false
		}
	}
	if companion != nil && !companion() {
		registry.mutex.Unlock()
		return false
	}
	registry.sessions[transaction.session] = transaction.next
	transaction.registry = nil
	transaction.retire = func() {
		registry.broker.CancelBindings(transaction.previous.appendIDs(nil))
	}
	registry.mutex.Unlock()
	return true
}

// Retire releases resources from a successfully replaced generation, once.
func (transaction *SyncTransaction) Retire() {
	if transaction != nil && transaction.retire != nil {
		retire := transaction.retire
		transaction.retire = nil
		retire()
	}
}

func (transaction *SyncTransaction) matchesPreviousLocked() bool {
	return transaction.registry.sessions[transaction.session] == transaction.previous
}

// Rollback discards the unpublished generation.
func (transaction *SyncTransaction) Rollback() {
	if transaction == nil || transaction.registry == nil {
		return
	}
	transaction.registry = nil
}
