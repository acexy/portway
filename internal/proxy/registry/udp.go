package registry

import (
	"errors"

	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/protocol"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

func (manager *Registry) newUDPBinding(
	clientID string,
	sessionID string,
	declaration protocol.ProxyDeclaration,
	endpoint *proxyudp.Endpoint,
) (*udpProxyBinding, error) {
	bindingID, err := control.NewID()
	if err != nil {
		return nil, err
	}
	binding := &udpProxyBinding{
		manager:     manager,
		clientID:    clientID,
		sessionID:   sessionID,
		bindingID:   bindingID,
		declaration: declaration,
		endpoint:    endpoint,
	}
	binding.runtime = proxyudp.NewBinding(
		manager.context,
		manager.udpConfiguration,
		endpoint,
		manager.linkBroker,
		manager.udpLimiter,
		manager.sourceFilter,
		binding.resolveTarget,
	)
	return binding, nil
}

func (binding *udpProxyBinding) resolveTarget() (link.Target, error) {
	binding.manager.mutex.Lock()
	defer binding.manager.mutex.Unlock()
	state := binding.manager.clients[binding.clientID]
	if state == nil || !state.active || state.sessionID != binding.sessionID ||
		state.udpProxies[binding.declaration.Name] != binding ||
		state.writer == nil {
		return link.Target{}, errors.New("UDP proxy binding is inactive")
	}
	return link.Target{
		ClientID:       binding.clientID,
		SessionID:      binding.sessionID,
		BindingName:    binding.declaration.Name,
		TrafficType:    link.TrafficTypeUDP,
		BindingID:      binding.bindingID,
		Writer:         state.writer,
		Authentication: state.authentication,
		MaxActiveLinks: state.maxActiveLinks,
	}, nil
}

func (binding *udpProxyBinding) close() {
	binding.runtime.Close()
}

func closeUDPBindings(
	bindings map[string]*udpProxyBinding,
	exclusions map[string]*udpProxyBinding,
) {
	for name, binding := range bindings {
		if exclusions[name] != binding {
			binding.close()
		}
	}
}

func closeUDPEndpoints(endpoints map[uint16]*proxyudp.Endpoint) {
	for _, endpoint := range endpoints {
		endpoint.Close()
	}
}

// The failing reader has stopped its socket. Never join it from this callback.
func (manager *Registry) retireFailedUDPEndpoint(port uint16, endpoint *proxyudp.Endpoint) {
	manager.mutex.Lock()
	if manager.udpEndpoints[port] != endpoint {
		manager.mutex.Unlock()
		return
	}
	manager.endpointRetirements.Add(1)
	defer manager.endpointRetirements.Done()
	manager.udpEndpointFailures++
	delete(manager.udpEndpoints, port)
	var retired []*udpProxyBinding
	if binding := manager.udpEndpointBindings[port]; binding != nil {
		retired = append(retired, binding)
		delete(manager.udpEndpointBindings, port)
	}
	if group := manager.udpMirrorGroups[port]; group != nil && group.udpEndpoint == endpoint {
		for _, binding := range group.udpMembers {
			retired = append(retired, binding)
		}
		group.udpEndpoint = nil
		clear(group.udpMembers)
	}
	var owners []*control.Writer
	for _, binding := range retired {
		state := manager.clients[binding.clientID]
		if state != nil && state.udpProxies[binding.declaration.Name] == binding {
			delete(state.udpProxies, binding.declaration.Name)
			if state.sessionID == binding.sessionID && state.writer != nil {
				owners = append(owners, state.writer)
			}
		}
	}
	manager.mutex.Unlock()
	// Capture the exact writer before unlocking so a replacement is never closed.
	for _, writer := range owners {
		_ = writer.Close()
	}
	for _, binding := range retired {
		manager.linkBroker.CancelBinding(binding.bindingID)
		binding.close()
	}
}
