package registry

import (
	"net"
	"net/netip"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

type syncCommitPreparation struct {
	resources             *syncCandidateResources
	clientID              string
	sessionID             string
	request               SyncRequest
	baseRevision          uint64
	authenticationMode    authentication.Mode
	results               []protocol.ProxyResult
	existingProxies       map[string]*tcpProxyBinding
	reusableEndpoints     map[uint16]*proxytcp.Endpoint
	reusableUDPEndpoints  map[uint16]*proxyudp.Endpoint
	nextProxies           map[string]*tcpProxyBinding
	declarationsByPort    map[uint16]protocol.ProxyDeclaration
	declarationsByUDPPort map[uint16]protocol.ProxyDeclaration
}

func (manager *Registry) publishSync(plan syncCommitPreparation) (SyncResult, func()) {
	manager.mutex.Lock()
	if rejection := manager.revalidateSyncLocked(&plan); rejection != nil {
		manager.mutex.Unlock()
		return *rejection, nil
	}
	state := manager.clients[plan.clientID]
	existingProxies, nextProxies := plan.existingProxies, plan.nextProxies
	existingUDPProxies, nextUDPProxies := plan.resources.existingUDPProxies, plan.resources.nextUDPProxies
	existingHTTPProxies, nextHTTPProxies := plan.resources.existingHTTPProxies, plan.resources.nextHTTPProxies
	result := SyncResult{Revision: plan.request.Revision, Status: SyncStatusApplied, Proxies: plan.results}
	// Install replacements first so withdrawing old bindings cannot release
	// a listener reused by another declaration in this same transaction.
	manager.publishTCPLocked(state, plan)
	manager.publishUDPLocked(state, plan)
	removedEndpoints := make(map[uint16]*proxytcp.Endpoint)
	removedUDPEndpoints := make(map[uint16]*proxyudp.Endpoint)
	var removedIDs []string
	var removedUDPBindings []*udpProxyBinding
	for name, existing := range existingProxies {
		if nextProxies[name] != existing {
			manager.detachTCPBindingLocked(existing, removedEndpoints)
			removedIDs = append(removedIDs, existing.bindingID)
		}
	}
	for name, existing := range existingUDPProxies {
		if nextUDPProxies[name] != existing {
			manager.detachUDPBindingLocked(existing, removedUDPEndpoints)
			removedIDs = append(removedIDs, existing.bindingID)
			removedUDPBindings = append(removedUDPBindings, existing)
		}
	}
	removedHTTPBindings := coll.MapFilterToSlice(existingHTTPProxies, func(name string, existing *httpProxyBinding) (*httpProxyBinding, bool) {
		removed := nextHTTPProxies[name] != existing
		if removed && manager.httpDomains[existing.declaration.Domain] == existing {
			delete(manager.httpDomains, existing.declaration.Domain)
		}
		return existing, removed
	})
	state.tcpProxies = nextProxies
	state.udpProxies = nextUDPProxies
	state.httpProxies = nextHTTPProxies
	for _, binding := range nextHTTPProxies {
		manager.httpDomains[binding.declaration.Domain] = binding
	}
	state.revision = plan.request.Revision
	manager.mutex.Unlock()

	return result, func() {
		closeTCPEndpoints(removedEndpoints)
		closeUDPEndpoints(removedUDPEndpoints)
		manager.linkBroker.CancelBindings(removedIDs)
		for _, binding := range removedHTTPBindings {
			binding.close()
		}
		for _, binding := range removedUDPBindings {
			binding.close()
		}
	}
}

func (manager *Registry) revalidateSyncLocked(plan *syncCommitPreparation) *SyncResult {
	clientID := plan.clientID
	existingProxies := plan.existingProxies
	existingUDPProxies := plan.resources.existingUDPProxies
	existingHTTPProxies := plan.resources.existingHTTPProxies
	nextHTTPProxies := plan.resources.nextHTTPProxies
	state, exists := manager.clients[clientID]
	if manager.closed || !exists || state.sessionID != plan.sessionID || state.revision != plan.baseRevision {
		return plan.reject(
			ErrorSessionInactive,
			"",
			"client session changed during registration",
		)
	}
	if reservationRejection := manager.managedReservationRejectionLocked(
		clientID,
		plan.authenticationMode,
		plan.request,
	); reservationRejection != nil {
		return reservationRejection
	}
	// Newly bound sockets were prepared outside the registration lock. A
	// concurrent reload can reserve their ports before they are published.
	for port := range plan.resources.newEndpoints {
		if group := manager.tcpMirrorGroups[port]; group != nil && !group.allows(clientID, state) {
			return plan.reject(ErrorMirrorMemberNotAllowed, plan.declarationsByPort[port].Name, "mirror group membership is not allowed")
		}
	}
	for port := range plan.resources.newUDPEndpoints {
		if group := manager.udpMirrorGroups[port]; group != nil && !group.allows(clientID, state) {
			return plan.reject(ErrorMirrorMemberNotAllowed, plan.declarationsByUDPPort[port].Name, "mirror group membership is not allowed")
		}
	}
	for port, endpoint := range plan.reusableEndpoints {
		group := manager.tcpMirrorGroups[port]
		mirrorOwned := group != nil && group.tcpEndpoint == endpoint &&
			group.allows(clientID, state)
		ordinaryOwned := group == nil && manager.endpointBindings[port] != nil &&
			manager.endpointBindings[port].clientID == clientID &&
			existingProxies[manager.endpointBindings[port].declaration.Name] == manager.endpointBindings[port]
		if manager.endpoints[port] != endpoint || !mirrorOwned && !ordinaryOwned {
			return plan.reject(
				ErrorPortConflict,
				plan.declarationsByPort[port].Name,
				"remote port ownership changed during registration",
			)
		}
	}
	for port, endpoint := range plan.reusableUDPEndpoints {
		currentBinding := manager.udpEndpointBindings[port]
		group := manager.udpMirrorGroups[port]
		mirrorOwned := group != nil && group.udpEndpoint == endpoint &&
			group.allows(clientID, state)
		ordinaryOwned := group == nil && currentBinding != nil && currentBinding.clientID == clientID &&
			existingUDPProxies[currentBinding.declaration.Name] == currentBinding
		if manager.udpEndpoints[port] != endpoint || !mirrorOwned && !ordinaryOwned {
			return plan.reject(
				ErrorPortConflict,
				plan.declarationsByUDPPort[port].Name,
				"UDP remote port ownership changed during registration",
			)
		}
	}
	for _, binding := range nextHTTPProxies {
		owner := manager.httpDomains[binding.declaration.Domain]
		if owner != nil && existingHTTPProxies[owner.declaration.Name] != owner {
			return plan.reject(ErrorDomainConflict, binding.declaration.Name, "HTTP domain ownership changed during registration")
		}
	}

	return nil
}

func (manager *Registry) publishTCPLocked(state *clientState, plan syncCommitPreparation) {
	clientID := plan.clientID
	for _, binding := range plan.nextProxies {
		if group := manager.tcpMirrorGroups[binding.declaration.RemotePort]; group != nil &&
			group.allows(clientID, state) {
			if group.tcpEndpoint == nil {
				group.tcpEndpoint = binding.endpoint
				endpoint := group.tcpEndpoint
				endpoint.SetHandler(func(visitor net.Conn) {
					manager.openMirrorVisitor(group, endpoint, visitor)
				})
			}
			group.tcpMembers[clientID] = binding
			delete(manager.endpointBindings, binding.declaration.RemotePort)
		} else {
			binding.endpoint.SetHandler(func(visitor net.Conn) {
				manager.openVisitor(binding.endpoint, binding, visitor)
			})
			manager.endpointBindings[binding.declaration.RemotePort] = binding
		}
		manager.endpoints[binding.declaration.RemotePort] = binding.endpoint
	}
}

func (manager *Registry) publishUDPLocked(state *clientState, plan syncCommitPreparation) {
	clientID := plan.clientID
	for _, binding := range plan.resources.nextUDPProxies {
		if group := manager.udpMirrorGroups[binding.declaration.RemotePort]; group != nil &&
			group.allows(clientID, state) {
			if group.udpEndpoint == nil {
				group.udpEndpoint = binding.endpoint
				group.udpEndpoint.SetHandler(func(source netip.AddrPort, payload []byte) {
					manager.handleMirrorDatagram(group, source, payload)
				})
			}
			group.udpMembers[clientID] = binding
			group.publishUDPResponder()
			delete(manager.udpEndpointBindings, binding.declaration.RemotePort)
		} else {
			binding.endpoint.SetResponder(binding.runtime)
			binding.endpoint.SetHandler(binding.runtime.HandleDatagram)
			manager.udpEndpointBindings[binding.declaration.RemotePort] = binding
		}
		manager.udpEndpoints[binding.declaration.RemotePort] = binding.endpoint
	}
}
