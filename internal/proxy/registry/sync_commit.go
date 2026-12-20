package registry

import (
	"crypto/sha256"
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
	requestID             string
	request               SyncRequest
	fingerprint           [sha256.Size]byte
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
	removedProxyNames := coll.MapFilterToSlice(existingProxies, func(name string, existing *tcpProxyBinding) (string, bool) {
		return name, nextProxies[name] != existing
	})
	removedUDPBindings := coll.MapFilterToSlice(existingUDPProxies, func(name string, existing *udpProxyBinding) (*udpProxyBinding, bool) {
		return existing, nextUDPProxies[name] != existing
	})
	removedHTTPBindings := coll.MapFilterToSlice(existingHTTPProxies, func(name string, existing *httpProxyBinding) (*httpProxyBinding, bool) {
		removed := nextHTTPProxies[name] != existing
		if removed && manager.httpDomains[existing.declaration.Domain] == existing {
			delete(manager.httpDomains, existing.declaration.Domain)
		}
		return existing, removed
	})
	removedEndpoints := manager.publishTCPLocked(state, plan)
	removedUDPEndpoints := manager.publishUDPLocked(state, plan)
	state.tcpProxies = nextProxies
	state.udpProxies = nextUDPProxies
	state.httpProxies = nextHTTPProxies
	for _, binding := range nextHTTPProxies {
		manager.httpDomains[binding.declaration.Domain] = binding
	}
	state.revision = plan.request.Revision
	state.fingerprint = plan.fingerprint
	state.lastRequestID = plan.requestID
	state.lastResult = result
	state.cacheSyncRequest(plan.requestID, plan.request.Revision, plan.fingerprint, result)
	manager.mutex.Unlock()

	return result, func() {
		closeTCPEndpoints(removedEndpoints)
		closeUDPEndpoints(removedUDPEndpoints)
		ids := make([]string, 0, len(removedProxyNames)+len(removedUDPBindings))
		for _, name := range removedProxyNames {
			ids = append(ids, existingProxies[name].bindingID)
		}
		for _, binding := range removedUDPBindings {
			ids = append(ids, binding.bindingID)
		}
		manager.linkBroker.CancelBindings(ids)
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

func (manager *Registry) publishTCPLocked(state *clientState, plan syncCommitPreparation) map[uint16]*proxytcp.Endpoint {
	clientID := plan.clientID
	existingProxies, nextProxies := plan.existingProxies, plan.nextProxies
	nextEndpoints := make(map[uint16]*proxytcp.Endpoint, len(nextProxies))
	for _, binding := range nextProxies {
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
		nextEndpoints[binding.declaration.RemotePort] = binding.endpoint
		manager.endpoints[binding.declaration.RemotePort] = binding.endpoint
	}
	removedEndpoints := make(map[uint16]*proxytcp.Endpoint)
	for _, existing := range existingProxies {
		endpoint := existing.endpoint
		remotePort := existing.declaration.RemotePort
		if group := manager.tcpMirrorGroups[remotePort]; group != nil &&
			group.tcpMembers[clientID] == existing && nextProxies[existing.declaration.Name] != existing {
			delete(group.tcpMembers, clientID)
		}
		if nextEndpoints[remotePort] != endpoint && manager.tcpMirrorGroups[remotePort] == nil {
			if manager.endpoints[remotePort] == endpoint {
				delete(manager.endpoints, existing.declaration.RemotePort)
				delete(manager.endpointBindings, existing.declaration.RemotePort)
			}
			removedEndpoints[existing.declaration.RemotePort] = endpoint
		}
	}

	return removedEndpoints
}

func (manager *Registry) publishUDPLocked(state *clientState, plan syncCommitPreparation) map[uint16]*proxyudp.Endpoint {
	clientID := plan.clientID
	existingUDPProxies, nextUDPProxies := plan.resources.existingUDPProxies, plan.resources.nextUDPProxies
	nextUDPEndpoints := make(map[uint16]*proxyudp.Endpoint, len(nextUDPProxies))
	for _, binding := range nextUDPProxies {
		if group := manager.udpMirrorGroups[binding.declaration.RemotePort]; group != nil &&
			group.allows(clientID, state) {
			if group.udpEndpoint == nil {
				group.udpEndpoint = binding.endpoint
				group.udpEndpoint.SetHandler(func(source netip.AddrPort, payload []byte) {
					manager.handleMirrorDatagram(group, source, payload)
				})
			}
			binding.runtime.SetResponseEnabled(clientID == group.configuration.PrimaryClientID)
			group.udpMembers[clientID] = binding
			delete(manager.udpEndpointBindings, binding.declaration.RemotePort)
		} else {
			binding.endpoint.SetHandler(binding.runtime.HandleDatagram)
			manager.udpEndpointBindings[binding.declaration.RemotePort] = binding
		}
		nextUDPEndpoints[binding.declaration.RemotePort] = binding.endpoint
		manager.udpEndpoints[binding.declaration.RemotePort] = binding.endpoint
	}
	removedUDPEndpoints := make(map[uint16]*proxyudp.Endpoint)
	for _, existing := range existingUDPProxies {
		endpoint := existing.endpoint
		remotePort := existing.declaration.RemotePort
		if group := manager.udpMirrorGroups[remotePort]; group != nil &&
			group.udpMembers[clientID] == existing && nextUDPProxies[existing.declaration.Name] != existing {
			delete(group.udpMembers, clientID)
		}
		if nextUDPEndpoints[remotePort] != endpoint && manager.udpMirrorGroups[remotePort] == nil {
			if manager.udpEndpoints[remotePort] == endpoint {
				delete(manager.udpEndpoints, remotePort)
				delete(manager.udpEndpointBindings, remotePort)
			}
			removedUDPEndpoints[remotePort] = endpoint
		}
	}

	return removedUDPEndpoints
}
