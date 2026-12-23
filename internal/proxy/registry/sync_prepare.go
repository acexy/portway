package registry

import (
	"net"
	"strconv"

	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

func (manager *Registry) prepareBindings(plan *syncCommitPreparation) *SyncResult {
	plan.nextProxies = make(map[string]*tcpProxyBinding, len(plan.declarationsByPort))
	plan.results = make([]protocol.ProxyResult, 0, len(plan.request.Proxies))
	for _, declaration := range plan.request.Proxies {
		var rejection *SyncResult
		switch declaration.Type {
		case protocol.ProxyTypeTCP:
			rejection = manager.prepareTCP(plan, declaration)
		case protocol.ProxyTypeUDP:
			rejection = manager.prepareUDP(plan, declaration)
		case protocol.ProxyTypeHTTP:
			rejection = manager.prepareHTTP(plan, declaration)
		}
		if rejection != nil {
			return rejection
		}
	}
	return nil
}

func (plan *syncCommitPreparation) record(declaration protocol.ProxyDeclaration, unchanged bool) {
	status := protocol.ProxyStatusActive
	if unchanged {
		status = protocol.ProxyStatusUnchanged
	}
	plan.results = append(plan.results, protocol.ProxyResult{
		Name: declaration.Name, Status: status,
		RemotePort: declaration.RemotePort, Domain: declaration.Domain,
	})
}

func (manager *Registry) prepareTCP(plan *syncCommitPreparation, declaration protocol.ProxyDeclaration) *SyncResult {
	existing := plan.existingProxies[declaration.Name]
	endpoint := plan.reusableEndpoints[declaration.RemotePort]
	unchanged := existing != nil && existing.endpoint == endpoint && sameProxyDeclaration(existing.declaration, declaration)
	binding := existing
	if !unchanged || existing.sessionID != plan.sessionID {
		if endpoint == nil {
			address := net.JoinHostPort(manager.proxyBindIP, strconv.Itoa(int(declaration.RemotePort)))
			var err error
			endpoint, err = proxytcp.Listen(manager.context, manager.logger.WithComponent("proxy_tcp"), address, manager.sourceFilter)
			if err != nil {
				return plan.reject(ErrorPortConflict, declaration.Name, "remote port is unavailable")
			}
			plan.resources.newEndpoints[declaration.RemotePort] = endpoint
		}
		bindingID, err := control.NewID()
		if err != nil {
			return plan.reject(ErrorInvalidRequest, declaration.Name, "generate proxy binding ID")
		}
		binding = &tcpProxyBinding{
			clientID: plan.clientID, sessionID: plan.sessionID, bindingID: bindingID,
			declaration: declaration, endpoint: endpoint,
		}
	}
	plan.nextProxies[declaration.Name] = binding
	plan.record(declaration, unchanged)
	return nil
}

func (manager *Registry) prepareUDP(plan *syncCommitPreparation, declaration protocol.ProxyDeclaration) *SyncResult {
	binding := plan.resources.existingUDPProxies[declaration.Name]
	endpoint := plan.reusableUDPEndpoints[declaration.RemotePort]
	unchanged := binding != nil && binding.endpoint == endpoint &&
		binding.sessionID == plan.sessionID && sameProxyDeclaration(binding.declaration, declaration)
	if !unchanged {
		var err error
		if endpoint == nil {
			address := net.JoinHostPort(manager.proxyBindIP, strconv.Itoa(int(declaration.RemotePort)))
			endpoint, err = proxyudp.Listen(manager.context, manager.logger.WithComponent("proxy_udp"),
				address, manager.sourceFilter, manager.udpConfiguration.MaxDatagramSize)
			if err != nil {
				return plan.reject(ErrorPortConflict, declaration.Name, "UDP remote port is unavailable")
			}
			plan.resources.newUDPEndpoints[declaration.RemotePort] = endpoint
		}
		binding, err = manager.newUDPBinding(plan.clientID, plan.sessionID, declaration, endpoint)
		if err != nil {
			return plan.reject(ErrorInvalidRequest, declaration.Name, "create UDP proxy binding")
		}
	}
	plan.resources.nextUDPProxies[declaration.Name] = binding
	plan.record(declaration, unchanged)
	return nil
}

func (manager *Registry) prepareHTTP(plan *syncCommitPreparation, declaration protocol.ProxyDeclaration) *SyncResult {
	binding := plan.resources.existingHTTPProxies[declaration.Name]
	localTarget := plan.request.ManagedHTTPTargets[declaration.Name]
	unchanged := binding != nil && binding.localTarget == localTarget &&
		binding.sessionID == plan.sessionID && sameProxyDeclaration(binding.declaration, declaration)
	if !unchanged {
		var err error
		binding, err = manager.newHTTPBinding(plan.clientID, plan.sessionID, declaration)
		if err != nil {
			return plan.reject(ErrorInvalidRequest, declaration.Name, "create HTTP proxy binding")
		}
		binding.localTarget = localTarget
	}
	plan.resources.nextHTTPProxies[declaration.Name] = binding
	plan.record(declaration, unchanged)
	return nil
}
