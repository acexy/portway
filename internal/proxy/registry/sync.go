package registry

import (
	"crypto/sha256"
	"crypto/subtle"
	"maps"

	"github.com/acexy/golang-toolkit/util/json"
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

func (manager *Registry) Sync(
	clientID string,
	sessionID string,
	requestID string,
	request SyncRequest,
) SyncResult {
	return manager.sync(clientID, sessionID, requestID, request, false, nil)
}

func (manager *Registry) sync(
	clientID string,
	sessionID string,
	requestID string,
	request SyncRequest,
	allowEmpty bool,
	coordinate func(func() bool) bool,
) SyncResult {
	if err := protocol.ValidateRequestID(requestID); err != nil {
		return rejectedSyncResult(
			request.Revision,
			ErrorInvalidRequest,
			"",
			err.Error(),
		)
	}
	fingerprintBytes, err := json.ToBytesError(request)
	if err != nil {
		return rejectedSyncResult(request.Revision, ErrorInvalidRequest, "", "encode proxy declaration")
	}
	plan := syncCommitPreparation{
		clientID: clientID, sessionID: sessionID, requestID: requestID,
		request: request, fingerprint: sha256.Sum256(fingerprintBytes),
	}
	if result := manager.snapshotSync(&plan, allowEmpty, coordinate); result != nil {
		return *result
	}
	// No Registry locks are held while opening sockets or building bindings.
	if rejection := manager.prepareSyncEndpoints(&plan); rejection != nil {
		plan.resources.rollback()
		return *rejection
	}
	if rejection := manager.prepareBindings(&plan); rejection != nil {
		plan.resources.rollback()
		return *rejection
	}
	return manager.commitSync(plan, coordinate)
}

func (plan *syncCommitPreparation) reject(code ErrorCode, name, message string) *SyncResult {
	result := rejectedSyncResult(plan.request.Revision, code, name, message)
	return &result
}

// Serialize the snapshot with publication. A cached request still participates
// in the Forward transaction, which must run outside the Registry state lock.
func (manager *Registry) snapshotSync(plan *syncCommitPreparation, allowEmpty bool, coordinate func(func() bool) bool) *SyncResult {
	manager.registrationMutex.Lock()
	defer manager.registrationMutex.Unlock()
	if result := manager.snapshotClient(plan); result != nil {
		if result.Status == SyncStatusApplied {
			coordinated := coordinateCachedSync(*result, coordinate)
			return &coordinated
		}
		return result
	}
	request := plan.request
	if !allowEmpty && plan.authenticationMode != authentication.ModeManaged && len(request.Proxies) == 0 {
		return plan.reject(ErrorInvalidProxy, "", "at least one proxy declaration is required")
	}
	if rejection := validateProxyDeclarations(request.Revision, request.Proxies, manager.httpEnabled, manager.httpsEnabled); rejection != nil {
		return rejection
	}
	return manager.snapshotEndpoints(plan)
}

func (manager *Registry) snapshotClient(plan *syncCommitPreparation) *SyncResult {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.closed {
		return plan.reject(ErrorSessionInactive, "", "proxy registry is closed")
	}
	state := manager.clients[plan.clientID]
	if state == nil || state.sessionID != plan.sessionID {
		return plan.reject(ErrorSessionInactive, "", "client session is not active")
	}
	revision := plan.request.Revision
	if cached, ok := state.requestCache[plan.requestID]; ok {
		if revision != cached.revision || subtle.ConstantTimeCompare(plan.fingerprint[:], cached.fingerprint[:]) != 1 {
			return plan.reject(ErrorInvalidRequest, "", "proxy request ID payload changed")
		}
		return &cached.result
	}
	if revision == 0 || revision < state.revision {
		return plan.reject(ErrorInvalidRequest, "", "proxy revision is stale")
	}
	if revision == state.revision {
		if subtle.ConstantTimeCompare(plan.fingerprint[:], state.fingerprint[:]) != 1 {
			return plan.reject(ErrorInvalidRequest, "", "proxy revision payload changed")
		}
		result := state.lastResult
		return &result
	}
	if len(plan.request.Proxies) > maxProxiesPerClient {
		return plan.reject(ErrorCapacityExceeded, "", "proxy limit exceeded")
	}
	plan.baseRevision = state.revision
	plan.authenticationMode = state.authentication.Mode
	plan.existingProxies = maps.Clone(state.tcpProxies)
	plan.resources = &syncCandidateResources{
		existingUDPProxies: maps.Clone(state.udpProxies), existingHTTPProxies: maps.Clone(state.httpProxies),
		newEndpoints: make(map[uint16]*proxytcp.Endpoint), newUDPEndpoints: make(map[uint16]*proxyudp.Endpoint),
		nextUDPProxies: make(map[string]*udpProxyBinding), nextHTTPProxies: make(map[string]*httpProxyBinding),
	}
	return nil
}

func (manager *Registry) snapshotEndpoints(plan *syncCommitPreparation) *SyncResult {
	plan.reusableEndpoints = make(map[uint16]*proxytcp.Endpoint)
	plan.reusableUDPEndpoints = make(map[uint16]*proxyudp.Endpoint)
	plan.declarationsByPort = make(map[uint16]protocol.ProxyDeclaration)
	plan.declarationsByUDPPort = make(map[uint16]protocol.ProxyDeclaration)
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if rejection := manager.managedReservationRejectionLocked(plan.clientID, plan.authenticationMode, plan.request); rejection != nil {
		return rejection
	}
	state := manager.clients[plan.clientID]
	for _, declaration := range plan.request.Proxies {
		port := declaration.RemotePort
		switch declaration.Type {
		case protocol.ProxyTypeTCP:
			plan.declarationsByPort[port] = declaration
			endpoint := manager.endpoints[port]
			if group := manager.tcpMirrorGroups[port]; group != nil {
				if !group.allows(plan.clientID, state) {
					return plan.reject(ErrorMirrorMemberNotAllowed, declaration.Name, "mirror group membership is not allowed")
				}
				if endpoint != nil && group.tcpEndpoint == endpoint {
					plan.reusableEndpoints[port] = endpoint
				}
				continue
			}
			if endpoint != nil {
				binding := manager.endpointBindings[port]
				if binding == nil || binding.clientID != plan.clientID || plan.existingProxies[binding.declaration.Name] != binding {
					return plan.reject(ErrorPortConflict, declaration.Name, "remote port is unavailable")
				}
				plan.reusableEndpoints[port] = endpoint
			}
		case protocol.ProxyTypeUDP:
			plan.declarationsByUDPPort[port] = declaration
			endpoint := manager.udpEndpoints[port]
			if group := manager.udpMirrorGroups[port]; group != nil {
				if !group.allows(plan.clientID, state) {
					return plan.reject(ErrorMirrorMemberNotAllowed, declaration.Name, "mirror group membership is not allowed")
				}
				if endpoint != nil && group.udpEndpoint == endpoint {
					plan.reusableUDPEndpoints[port] = endpoint
				}
				continue
			}
			if endpoint != nil {
				binding := manager.udpEndpointBindings[port]
				if binding == nil || binding.clientID != plan.clientID || plan.resources.existingUDPProxies[binding.declaration.Name] != binding {
					return plan.reject(ErrorPortConflict, declaration.Name, "UDP remote port is unavailable")
				}
				plan.reusableUDPEndpoints[port] = endpoint
			}
		}
	}
	return nil
}
