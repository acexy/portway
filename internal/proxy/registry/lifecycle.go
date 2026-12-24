package registry

import (
	"sync"

	"github.com/acexy/golang-toolkit/util/coll"

	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

// Activate makes a fully registered client available to public traffic.
func (manager *Registry) Activate(clientID string, sessionID string) {
	manager.activate(clientID, sessionID, false)
}

// CompleteRollout is the only activation that can clear an online rollout fence.
func (manager *Registry) CompleteRollout(clientID string, sessionID string) {
	manager.activate(clientID, sessionID, true)
}

func (manager *Registry) activate(clientID string, sessionID string, committed bool) {
	manager.mutex.Lock()
	state, exists := manager.clients[clientID]
	if !exists || state.sessionID != sessionID {
		manager.mutex.Unlock()
		return
	}
	// Either transition may finish first. Neither may undo the other's gate.
	if committed {
		state.rolloutPending = false
	} else {
		state.suspended = false
	}
	if state.suspended || state.rolloutPending {
		manager.mutex.Unlock()
		return
	}
	state.active = true
	joins := manager.mirrorTCPJoinsLocked(clientID, state)
	manager.mutex.Unlock()
	for _, join := range joins {
		join.session.AddTarget(join.target)
	}
}

// Active reports whether the specified Session currently accepts public traffic.
func (manager *Registry) Active(clientID string, sessionID string) bool {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	state, exists := manager.clients[clientID]
	return exists && state.sessionID == sessionID && state.active
}

// Deactivate fences new traffic, including after heartbeat recovery, until commit.
func (manager *Registry) Deactivate(clientID string, sessionID string) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	state, exists := manager.clients[clientID]
	if !exists || state.sessionID != sessionID {
		return
	}
	state.active = false
	state.rolloutPending = true
}

// Suspend rejects new traffic and closes links for a disconnected session.
func (manager *Registry) Suspend(clientID string, sessionID string) {
	manager.mutex.Lock()
	state, exists := manager.clients[clientID]
	if !exists || state.sessionID != sessionID {
		manager.mutex.Unlock()
		return
	}
	retire := manager.suspendLocked(clientID, state)
	manager.mutex.Unlock()
	retire()
}

func (manager *Registry) suspendLocked(clientID string, state *clientState) func() {
	state.active = false
	state.suspended = true
	sessionID := state.sessionID
	stopRequests := make([]func(), 0, len(state.httpProxies))
	for _, binding := range state.httpProxies {
		stopRequests = append(stopRequests, binding.runtime.Suspend())
	}
	udpBindings := coll.MapValues(state.udpProxies)
	return func() {
		manager.linkBroker.CancelSession(clientID, sessionID)
		for _, stop := range stopRequests {
			stop()
		}
		for _, binding := range udpBindings {
			binding.runtime.Suspend()
		}
	}
}

// Remove permanently releases every proxy owned by one session.
func (manager *Registry) Remove(clientID string, sessionID string) {
	manager.Detach(clientID, sessionID)()
}

// Detach atomically removes a Session's routes and returns an idempotent
// cleanup callback for potentially blocking resource closure outside locks.
func (manager *Registry) Detach(clientID string, sessionID string) func() {
	manager.registrationMutex.Lock()
	defer manager.registrationMutex.Unlock()

	manager.mutex.Lock()
	state, exists := manager.clients[clientID]
	if !exists || state.sessionID != sessionID {
		manager.mutex.Unlock()
		return func() {}
	}
	delete(manager.clients, clientID)
	endpoints := make(map[uint16]*proxytcp.Endpoint, len(state.tcpProxies))
	for _, binding := range state.tcpProxies {
		manager.detachTCPBindingLocked(binding, endpoints)
	}
	udpEndpoints := make(map[uint16]*proxyudp.Endpoint, len(state.udpProxies))
	for _, binding := range state.udpProxies {
		manager.detachUDPBindingLocked(binding, udpEndpoints)
	}
	for _, binding := range state.httpProxies {
		if manager.httpDomains[binding.declaration.Domain] == binding {
			delete(manager.httpDomains, binding.declaration.Domain)
		}
	}
	manager.mutex.Unlock()

	return sync.OnceFunc(func() {
		closeTCPEndpoints(endpoints)
		closeUDPEndpoints(udpEndpoints)
		manager.linkBroker.CancelSession(clientID, sessionID)
		closeHTTPBindings(state.httpProxies, nil)
		closeUDPBindings(state.udpProxies, nil)
	})
}

// A replacement may already own the same endpoint. Only the current binding
// can detach its route, and only the last mirror member retires the socket.
func (manager *Registry) detachTCPBindingLocked(binding *tcpProxyBinding, retired map[uint16]*proxytcp.Endpoint) {
	port := binding.declaration.RemotePort
	if group := manager.tcpMirrorGroups[port]; group != nil {
		if group.tcpMembers[binding.clientID] != binding {
			return
		}
		delete(group.tcpMembers, binding.clientID)
		if len(group.tcpMembers) != 0 {
			return
		}
		for session := range group.tcpSessions {
			session.Cancel()
		}
		group.tcpEndpoint = nil
	} else if manager.endpointBindings[port] != binding {
		return
	}
	delete(manager.endpoints, port)
	delete(manager.endpointBindings, port)
	retired[port] = binding.endpoint
}

func (manager *Registry) detachUDPBindingLocked(binding *udpProxyBinding, retired map[uint16]*proxyudp.Endpoint) {
	port := binding.declaration.RemotePort
	if group := manager.udpMirrorGroups[port]; group != nil {
		if group.udpMembers[binding.clientID] != binding {
			return
		}
		delete(group.udpMembers, binding.clientID)
		if len(group.udpMembers) != 0 {
			group.publishUDPResponder()
			return
		}
		group.udpEndpoint = nil
	} else if manager.udpEndpointBindings[port] != binding {
		return
	}
	binding.endpoint.SetResponder(nil)
	delete(manager.udpEndpoints, port)
	delete(manager.udpEndpointBindings, port)
	retired[port] = binding.endpoint
}

// Close releases all registry-owned resources.
func (manager *Registry) Close() {
	manager.registrationMutex.Lock()
	defer manager.registrationMutex.Unlock()

	manager.mutex.Lock()
	manager.closed = true
	for _, group := range manager.tcpMirrorGroups {
		for session := range group.tcpSessions {
			session.Cancel()
		}
	}
	endpoints := make(map[uint16]*proxytcp.Endpoint, len(manager.endpoints))
	udpEndpoints := make(map[uint16]*proxyudp.Endpoint, len(manager.udpEndpoints))
	udpBindings := make([]*udpProxyBinding, 0)
	httpBindings := coll.MapValues(manager.httpDomains)
	for port, endpoint := range manager.endpoints {
		endpoints[port] = endpoint
	}
	for port, endpoint := range manager.udpEndpoints {
		udpEndpoints[port] = endpoint
	}
	for _, state := range manager.clients {
		for _, binding := range state.udpProxies {
			udpBindings = append(udpBindings, binding)
		}
	}
	manager.clients = make(map[string]*clientState)
	manager.endpoints = make(map[uint16]*proxytcp.Endpoint)
	manager.endpointBindings = make(map[uint16]*tcpProxyBinding)
	manager.udpEndpoints = make(map[uint16]*proxyudp.Endpoint)
	manager.udpEndpointBindings = make(map[uint16]*udpProxyBinding)
	manager.tcpMirrorGroups = make(map[uint16]*mirrorGroup)
	manager.udpMirrorGroups = make(map[uint16]*mirrorGroup)
	manager.httpDomains = make(map[string]*httpProxyBinding)
	manager.mutex.Unlock()

	closeTCPEndpoints(endpoints)
	manager.endpointRetirements.Wait()
	manager.mirrorVisitors.Wait()
	closeUDPEndpoints(udpEndpoints)
	for _, binding := range udpBindings {
		binding.close()
	}
	for _, binding := range httpBindings {
		binding.close()
	}
}

func closeTCPEndpoints(endpoints map[uint16]*proxytcp.Endpoint) {
	for _, endpoint := range endpoints {
		endpoint.Close()
	}
}
