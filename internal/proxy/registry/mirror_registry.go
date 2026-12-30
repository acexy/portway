package registry

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/acexy/golang-toolkit/util/coll"
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/proxy/mirror"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

// ConfigureMirrorGroups atomically replaces the server-owned mirror group set.
func (manager *Registry) ConfigureMirrorGroups(configuration config.ProxyMirrorConfig) error {
	manager.registrationMutex.Lock()
	defer manager.registrationMutex.Unlock()
	return manager.configureMirrorGroupsLocked(configuration)
}

func (manager *Registry) configureMirrorGroupsLocked(configuration config.ProxyMirrorConfig) error {
	candidatesTCP, candidatesUDP := newMirrorGroups(configuration)
	manager.mutex.Lock()
	if manager.closed {
		manager.mutex.Unlock()
		return fmt.Errorf("proxy registry is closed")
	}
	if err := manager.adoptMirrorEndpointsLocked(candidatesTCP, candidatesUDP); err != nil {
		manager.mutex.Unlock()
		return err
	}
	retire := manager.replaceMirrorGroupsLocked(candidatesTCP, candidatesUDP)
	responseUpdates := make(map[*mirror.TCPSession]string)
	var joins []mirrorTCPJoin
	for _, group := range candidatesTCP {
		for session := range group.tcpSessions {
			responseUpdates[session] = group.configuration.PrimaryClientID
		}
	}
	for clientID, state := range manager.clients {
		if state.active {
			joins = append(joins, manager.mirrorTCPJoinsLocked(clientID, state)...)
		}
	}
	manager.mutex.Unlock()

	// Publish response eligibility without waiting for an in-flight bounded write.
	for session, primary := range responseUpdates {
		session.SetPrimary(primary)
	}
	for _, join := range joins {
		join.session.AddTarget(join.target)
	}

	retire()
	return nil
}

func newMirrorGroups(configuration config.ProxyMirrorConfig) (map[uint16]*mirrorGroup, map[uint16]*mirrorGroup) {
	candidatesTCP := make(map[uint16]*mirrorGroup)
	candidatesUDP := make(map[uint16]*mirrorGroup)
	appendGroups := func(mode authentication.Mode, groups []config.ProxyMirrorGroupConfig) {
		for _, groupConfiguration := range groups {
			for _, port := range groupConfiguration.Public.Ports() {
				group := &mirrorGroup{
					configuration: groupConfiguration,
					port:          port,
					mode:          mode,
					tcpMembers:    make(map[string]*tcpProxyBinding),
					udpMembers:    make(map[string]*udpProxyBinding),
					tcpSessions:   make(map[*mirror.TCPSession]struct{}),
				}
				if groupConfiguration.Type == protocol.ProxyTypeTCP {
					candidatesTCP[port] = group
				} else {
					candidatesUDP[port] = group
				}
			}
		}
	}
	appendGroups(authentication.ModeGoverned, configuration.Governed)
	appendGroups(authentication.ModeManaged, configuration.Managed)

	return candidatesTCP, candidatesUDP
}

// Only candidates are modified until all ports have passed ownership checks.
func (manager *Registry) adoptMirrorEndpointsLocked(candidatesTCP, candidatesUDP map[uint16]*mirrorGroup) error {
	for port, candidate := range candidatesTCP {
		if existing := manager.tcpMirrorGroups[port]; existing != nil {
			candidate.tcpEndpoint = existing.tcpEndpoint
			for clientID, binding := range existing.tcpMembers {
				if candidate.allows(clientID, manager.clients[clientID]) {
					candidate.tcpMembers[clientID] = binding
				}
			}
			continue
		}
		if endpoint := manager.endpoints[port]; endpoint != nil {
			binding := manager.endpointBindings[port]
			var state *clientState
			if binding != nil {
				state = manager.clients[binding.clientID]
			}
			if binding == nil || !candidate.allows(binding.clientID, state) {
				return fmt.Errorf("mirror TCP port %d is already in use", port)
			}
			candidate.tcpEndpoint = endpoint
			candidate.tcpMembers[binding.clientID] = binding
		}
	}
	for port, candidate := range candidatesUDP {
		if existing := manager.udpMirrorGroups[port]; existing != nil {
			candidate.udpEndpoint = existing.udpEndpoint
			for clientID, binding := range existing.udpMembers {
				if candidate.allows(clientID, manager.clients[clientID]) {
					candidate.udpMembers[clientID] = binding
				}
			}
			continue
		}
		if endpoint := manager.udpEndpoints[port]; endpoint != nil {
			binding := manager.udpEndpointBindings[port]
			var state *clientState
			if binding != nil {
				state = manager.clients[binding.clientID]
			}
			if binding == nil || !candidate.allows(binding.clientID, state) {
				return fmt.Errorf("mirror UDP port %d is already in use", port)
			}
			candidate.udpEndpoint = endpoint
			candidate.udpMembers[binding.clientID] = binding
		}
	}

	return nil
}

func (manager *Registry) replaceMirrorGroupsLocked(candidatesTCP, candidatesUDP map[uint16]*mirrorGroup) func() {
	removedTCP := make(map[uint16]*proxytcp.Endpoint)
	removedUDP := make(map[uint16]*proxyudp.Endpoint)
	removedBindings := make([]string, 0)
	removedUDPBindings := make([]*udpProxyBinding, 0)
	for port, old := range manager.tcpMirrorGroups {
		candidate := candidatesTCP[port]
		if candidate == nil || candidate.mode != old.mode {
			for session := range old.tcpSessions {
				session.Cancel()
			}
		}
		if candidate == nil && old.tcpEndpoint != nil {
			removedTCP[port] = old.tcpEndpoint
		}
		for clientID, binding := range old.tcpMembers {
			if candidate == nil || candidate.tcpMembers[clientID] != binding {
				removedBindings = append(removedBindings, binding.bindingID)
				if state := manager.clients[binding.clientID]; state != nil &&
					state.tcpProxies[binding.declaration.Name] == binding {
					delete(state.tcpProxies, binding.declaration.Name)
				}
			}
		}
	}
	for port, old := range manager.udpMirrorGroups {
		candidate := candidatesUDP[port]
		if candidate == nil && old.udpEndpoint != nil {
			removedUDP[port] = old.udpEndpoint
		}
		for clientID, binding := range old.udpMembers {
			if candidate == nil || candidate.udpMembers[clientID] != binding {
				removedUDPBindings = append(removedUDPBindings, binding)
				if state := manager.clients[binding.clientID]; state != nil &&
					state.udpProxies[binding.declaration.Name] == binding {
					delete(state.udpProxies, binding.declaration.Name)
				}
			}
		}
	}

	// Keep the live-session owner stable when an endpoint remains authorized.
	for port, candidate := range candidatesTCP {
		if old := manager.tcpMirrorGroups[port]; old != nil && old.mode == candidate.mode {
			old.configuration = candidate.configuration
			old.tcpMembers = candidate.tcpMembers
			candidatesTCP[port] = old
		}
	}
	for port, candidate := range candidatesTCP {
		if len(candidate.tcpMembers) == 0 && candidate.tcpEndpoint != nil {
			for session := range candidate.tcpSessions {
				session.Cancel()
			}
			removedTCP[port] = candidate.tcpEndpoint
			candidate.tcpEndpoint = nil
		}
	}
	for port, candidate := range candidatesUDP {
		if len(candidate.udpMembers) == 0 && candidate.udpEndpoint != nil {
			removedUDP[port] = candidate.udpEndpoint
			candidate.udpEndpoint = nil
		}
	}
	manager.tcpMirrorGroups = candidatesTCP
	manager.udpMirrorGroups = candidatesUDP
	for port, group := range candidatesTCP {
		if group.tcpEndpoint == nil {
			continue
		}
		manager.endpoints[port] = group.tcpEndpoint
		delete(manager.endpointBindings, port)
		endpoint := group.tcpEndpoint
		endpoint.SetHandler(func(visitor net.Conn) {
			manager.openMirrorVisitor(group, endpoint, visitor)
		})
	}
	for port, group := range candidatesUDP {
		if group.udpEndpoint == nil {
			continue
		}
		manager.udpEndpoints[port] = group.udpEndpoint
		delete(manager.udpEndpointBindings, port)
		group.udpEndpoint.SetHandler(func(source netip.AddrPort, payload []byte) {
			manager.handleMirrorDatagram(group, source, payload)
		})
		group.publishUDPResponder()
	}
	for port := range removedTCP {
		delete(manager.endpoints, port)
	}
	for port, endpoint := range removedUDP {
		endpoint.SetResponder(nil)
		delete(manager.udpEndpoints, port)
	}

	return func() {
		closeTCPEndpoints(removedTCP)
		closeUDPEndpoints(removedUDP)
		manager.linkBroker.CancelBindings(removedBindings)
		for _, binding := range removedUDPBindings {
			binding.close()
		}
	}
}

func (group *mirrorGroup) publishUDPResponder() {
	var responder *proxyudp.Binding
	if primary := group.udpMembers[group.configuration.PrimaryClientID]; primary != nil {
		responder = primary.runtime
	}
	group.udpEndpoint.SetResponder(responder)
}

func (group *mirrorGroup) allows(clientID string, state *clientState) bool {
	if state == nil || state.authentication.Mode != group.mode {
		return false
	}
	return group.allowsMode(clientID, state.authentication.Mode)
}

func (group *mirrorGroup) allowsMode(clientID string, mode authentication.Mode) bool {
	if group.mode != mode {
		return false
	}
	return coll.SliceContains(group.configuration.ClientIDs, clientID)
}

func (manager *Registry) handleMirrorDatagram(
	group *mirrorGroup,
	source netip.AddrPort,
	payload []byte,
) {
	manager.mutex.Lock()
	if manager.udpMirrorGroups[group.port] != group {
		manager.mutex.Unlock()
		return
	}
	// Membership is bounded by configuration validation. Snapshot onto the
	// stack and dispatch outside the registry lock, primary first.
	var members [config.MaxProxyMirrorMembers]*udpProxyBinding
	bindings := members[:0]
	add := func(clientID string) {
		binding := group.udpMembers[clientID]
		if binding == nil {
			return
		}
		state := manager.clients[binding.clientID]
		if state != nil && state.active && state.sessionID == binding.sessionID &&
			state.udpProxies[binding.declaration.Name] == binding {
			bindings = append(bindings, binding)
		}
	}
	primary := group.configuration.PrimaryClientID
	add(primary)
	for _, clientID := range group.configuration.ClientIDs {
		if clientID != primary {
			add(clientID)
		}
	}
	manager.mutex.Unlock()
	for _, binding := range bindings {
		binding.runtime.HandleMirrorDatagram(source, payload)
	}
}
