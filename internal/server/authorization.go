package server

import (
	"strings"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
)

type forwardIdentity struct {
	mode     authentication.Mode
	clientID string
}

type forwardPolicyIndex struct {
	enabled bool
	global  config.ForwardRuleIndex
	clients map[forwardIdentity]config.ForwardRuleIndex
	udp     config.UDPConfig
}

func indexForwardPolicy(configuration config.ServerConfig) *forwardPolicyIndex {
	policy := &forwardPolicyIndex{
		enabled: configuration.Forwards.Enabled,
		global:  config.IndexForwardRules(configuration.Forwards.Rules),
		clients: make(map[forwardIdentity]config.ForwardRuleIndex),
		udp:     config.EffectiveForwardUDPConfig(configuration.Forwards),
	}
	for id, client := range configuration.GovernedClients {
		policy.clients[forwardIdentity{authentication.ModeGoverned, id}] = config.IndexForwardRules(client.Permissions.Forwards.Rules)
	}
	for id, client := range configuration.ManagedClients {
		if len(client.Permissions.Forwards.Rules) != 0 {
			policy.clients[forwardIdentity{authentication.ModeManaged, id}] = config.IndexForwardRules(client.Permissions.Forwards.Rules)
		} else {
			policy.clients[forwardIdentity{authentication.ModeManaged, id}] = policy.global
		}
	}
	return policy
}

type forwardDecision struct {
	global, client     config.ForwardRuleMatch
	configured, active bool
}

func (policy *forwardPolicyIndex) evaluate(identity authentication.Context, declaration protocol.ForwardDeclaration) forwardDecision {
	var result forwardDecision
	kind, ip, port := declaration.Type, declaration.TargetIP, declaration.TargetPort
	result.global, result.configured = policy.global.Match(kind, ip, port)
	if result.configured {
		switch identity.Mode {
		case authentication.ModeShared:
		case authentication.ModeGoverned, authentication.ModeManaged:
			result.client, result.configured = policy.clients[forwardIdentity{identity.Mode, identity.ClientID}].Match(kind, ip, port)
		default:
			return forwardDecision{}
		}
	}
	result.active = result.configured && policy.enabled
	return result
}

func forwardPolicyChanged(current, candidate *forwardPolicyIndex, identity authentication.Context, declaration protocol.ForwardDeclaration) bool {
	if declaration.Type == protocol.ForwardTypeUDP && current.udp != candidate.udp {
		return true
	}
	return current.evaluate(identity, declaration) != candidate.evaluate(identity, declaration)
}

func (s *Service) forwardPolicy(identity authentication.Context, declaration protocol.ForwardDeclaration) (bool, bool) {
	result := s.configuration.forwardIndex().evaluate(identity, declaration)
	return result.configured, result.active
}

func (s *Service) validateGovernedProxies(
	clientID string,
	request proxyregistry.SyncRequest,
) *proxyregistry.SyncResult {
	clientConfiguration, exists := s.configuration.governedClient(clientID)
	if !exists {
		return governedRejection(
			request.Revision,
			proxyregistry.ErrorInvalidRequest,
			"",
			"governed client configuration is unavailable",
		)
	}
	permissions := clientConfiguration.Permissions.Proxies
	typeCounts := make(map[protocol.ProxyType]int)
	for _, declaration := range request.Proxies {
		allowed := (declaration.Type == protocol.ProxyTypeTCP && permissions.TCP != nil) ||
			(declaration.Type == protocol.ProxyTypeUDP && permissions.UDP != nil) ||
			(declaration.Type == protocol.ProxyTypeHTTP && permissions.HTTP != nil)
		if !allowed {
			return governedRejection(
				request.Revision,
				proxyregistry.ErrorProxyTypeNotAllowed,
				declaration.Name,
				"proxy type is not allowed",
			)
		}
		typeCounts[declaration.Type]++
		switch declaration.Type {
		case protocol.ProxyTypeTCP:
			if !portAllowed(declaration.RemotePort, permissions.TCP.PortRanges) {
				return governedRejection(
					request.Revision,
					proxyregistry.ErrorRemotePortNotAllowed,
					declaration.Name,
					"remote TCP port is not allowed",
				)
			}
		case protocol.ProxyTypeUDP:
			if !portAllowed(declaration.RemotePort, permissions.UDP.PortRanges) {
				return governedRejection(
					request.Revision,
					proxyregistry.ErrorRemotePortNotAllowed,
					declaration.Name,
					"remote UDP port is not allowed",
				)
			}
		case protocol.ProxyTypeHTTP:
			if !domainAllowed(declaration.Domain, permissions.HTTP.Domains) {
				return governedRejection(
					request.Revision,
					proxyregistry.ErrorDomainNotAllowed,
					declaration.Name,
					"HTTP domain is not allowed",
				)
			}
			for _, scheme := range declaration.PublicSchemes {
				if !publicSchemeAllowed(scheme, permissions.HTTP.PublicSchemes) {
					return governedRejection(
						request.Revision,
						proxyregistry.ErrorPublicSchemeNotAllowed,
						declaration.Name,
						"HTTP public scheme is not allowed",
					)
				}
			}
		}
	}
	limits := permissions.Limits
	if (limits.MaxTotal > 0 && len(request.Proxies) > limits.MaxTotal) ||
		(limits.MaxTCP > 0 && typeCounts[protocol.ProxyTypeTCP] > limits.MaxTCP) ||
		(limits.MaxUDP > 0 && typeCounts[protocol.ProxyTypeUDP] > limits.MaxUDP) ||
		(limits.MaxHTTP > 0 && typeCounts[protocol.ProxyTypeHTTP] > limits.MaxHTTP) {
		return governedRejection(
			request.Revision,
			proxyregistry.ErrorClientLimitExceeded,
			"",
			"client proxy limit exceeded",
		)
	}
	return nil
}

func (s *Service) validateGovernedForwardLimits(clientID string, declarations []protocol.ForwardDeclaration) *protocol.ConfigurationError {
	client, exists := s.configuration.governedClient(clientID)
	if !exists {
		return configurationForwardError(&protocol.ForwardError{
			Code: protocol.ForwardErrorInvalidRequest, Message: "governed client configuration is unavailable",
		})
	}
	var tcpCount, udpCount int
	for _, declaration := range declarations {
		switch declaration.Type {
		case protocol.ForwardTypeTCP:
			tcpCount++
		case protocol.ForwardTypeUDP:
			udpCount++
		}
	}
	limits := client.Permissions.Forwards.Limits
	if (limits.MaxTotal > 0 && len(declarations) > limits.MaxTotal) ||
		(limits.MaxTCP > 0 && tcpCount > limits.MaxTCP) ||
		(limits.MaxUDP > 0 && udpCount > limits.MaxUDP) {
		return configurationForwardError(&protocol.ForwardError{
			Code: protocol.ForwardErrorLimitExceeded, Message: "client Forward limit exceeded",
		})
	}
	return nil
}

func publicSchemeAllowed(
	requested protocol.HTTPPublicScheme,
	allowed []protocol.HTTPPublicScheme,
) bool {
	if len(allowed) == 0 {
		return requested == protocol.HTTPPublicSchemeHTTP
	}
	return coll.SliceContains(allowed, requested)
}

func portAllowed(port uint16, ranges []config.PortRange) bool {
	return coll.SliceContainsBy(ranges, func(portRange config.PortRange) bool {
		return port >= portRange.Start && port <= portRange.End
	})
}

func domainAllowed(domain string, patterns []string) bool {
	for _, pattern := range patterns {
		if pattern == domain {
			return true
		}
		if !strings.HasPrefix(pattern, "*.") {
			continue
		}
		suffix := strings.TrimPrefix(pattern, "*.")
		if !strings.HasSuffix(domain, "."+suffix) {
			continue
		}
		prefix := strings.TrimSuffix(domain, "."+suffix)
		if prefix != "" && !strings.Contains(prefix, ".") {
			return true
		}
	}
	return false
}

func governedRejection(
	revision uint64,
	code proxyregistry.ErrorCode,
	proxyName string,
	message string,
) *proxyregistry.SyncResult {
	return &proxyregistry.SyncResult{
		Revision: revision,
		Status:   proxyregistry.SyncStatusRejected,
		Proxies:  []protocol.ProxyResult{},
		Error: &proxyregistry.Error{
			Code:      code,
			Message:   message,
			ProxyName: proxyName,
			Retryable: false,
		},
	}
}
