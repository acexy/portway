package registry

import (
	"maps"

	"github.com/acexy/portway/internal/limits"
	"github.com/acexy/portway/internal/protocol"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

// Sync prepares one new revision. The control session handles replay of the
// full declaration before entering either registry. A Forward-only update can
// withdraw every proxy. The optional coordinator calls publish synchronously
// once under its own publication barrier, without I/O or cleanup.
func (manager *Registry) Sync(
	clientID, sessionID string,
	request SyncRequest,
	coordinate func(publish func() bool) bool,
) SyncResult {
	plan := syncCommitPreparation{clientID: clientID, sessionID: sessionID, request: request}
	if result := manager.snapshotSync(&plan); result != nil {
		return *result
	}
	// No Registry locks are held while opening sockets or building bindings.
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

func (manager *Registry) snapshotSync(plan *syncCommitPreparation) *SyncResult {
	manager.registrationMutex.Lock()
	defer manager.registrationMutex.Unlock()
	if result := manager.snapshotClient(plan); result != nil {
		return result
	}
	request := plan.request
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
	if plan.request.Revision <= state.revision {
		return plan.reject(ErrorInvalidRequest, "", "proxy revision must increase")
	}
	if len(plan.request.Proxies) > limits.HardMaxBindingsPerClient {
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
		case protocol.ProxyTypeHTTP:
			owner := manager.httpDomains[declaration.Domain]
			if owner != nil && plan.resources.existingHTTPProxies[owner.declaration.Name] != owner {
				return plan.reject(ErrorDomainConflict, declaration.Name, "HTTP domain is unavailable")
			}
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
