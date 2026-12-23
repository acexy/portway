package registry

import (
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
)

func validateProxyDeclarations(
	revision uint64,
	declarations []protocol.ProxyDeclaration,
	httpEnabled bool,
	httpsEnabled bool,
) *SyncResult {
	names := make(map[string]struct{}, len(declarations))
	tcpPorts := make(map[uint16]struct{})
	udpPorts := make(map[uint16]struct{})
	httpDomains := make(map[string]struct{})
	for _, declaration := range declarations {
		if config.ValidateResourceName(declaration.Name) != nil {
			result := rejectedSyncResult(
				revision,
				ErrorInvalidProxy,
				declaration.Name,
				"invalid proxy declaration",
			)
			return &result
		}
		switch declaration.Type {
		case protocol.ProxyTypeTCP, protocol.ProxyTypeUDP:
			ports, network := tcpPorts, "TCP"
			if declaration.Type == protocol.ProxyTypeUDP {
				ports, network = udpPorts, "UDP"
			}
			if declaration.RemotePort == 0 || declaration.Domain != "" || len(declaration.PublicSchemes) != 0 {
				result := rejectedSyncResult(revision, ErrorInvalidProxy, declaration.Name, "invalid "+network+" proxy declaration")
				return &result
			}
			if _, duplicate := ports[declaration.RemotePort]; duplicate {
				result := rejectedSyncResult(revision, ErrorInvalidProxy, declaration.Name, "duplicate "+network+" remote port")
				return &result
			}
			ports[declaration.RemotePort] = struct{}{}
		case protocol.ProxyTypeHTTP:
			if declaration.RemotePort != 0 ||
				config.ValidateHTTPDomain(declaration.Domain) != nil ||
				!validPublicSchemes(declaration.PublicSchemes) {
				result := rejectedSyncResult(revision, ErrorInvalidProxy, declaration.Name, "invalid HTTP proxy declaration")
				return &result
			}
			if (declaration.AllowsPublicScheme(protocol.HTTPPublicSchemeHTTP) &&
				!httpEnabled) ||
				(declaration.AllowsPublicScheme(protocol.HTTPPublicSchemeHTTPS) &&
					!httpsEnabled) {
				result := rejectedSyncResult(
					revision,
					ErrorPublicSchemeUnavailable,
					declaration.Name,
					"requested public scheme is unavailable",
				)
				return &result
			}
			if _, duplicate := httpDomains[declaration.Domain]; duplicate {
				result := rejectedSyncResult(revision, ErrorInvalidProxy, declaration.Name, "duplicate HTTP domain")
				return &result
			}
			httpDomains[declaration.Domain] = struct{}{}
		default:
			result := rejectedSyncResult(revision, ErrorInvalidProxy, declaration.Name, "unsupported proxy type")
			return &result
		}
		if _, duplicate := names[declaration.Name]; duplicate {
			result := rejectedSyncResult(
				revision,
				ErrorInvalidProxy,
				declaration.Name,
				"duplicate proxy name",
			)
			return &result
		}
		names[declaration.Name] = struct{}{}
	}
	return nil
}

func validPublicSchemes(schemes []protocol.HTTPPublicScheme) bool {
	// Only HTTP and HTTPS are defined. Reject oversized input without
	// allocating a set proportional to the untrusted declaration.
	if len(schemes) > 2 || (len(schemes) == 2 && schemes[0] == schemes[1]) {
		return false
	}
	for _, scheme := range schemes {
		if scheme != protocol.HTTPPublicSchemeHTTP && scheme != protocol.HTTPPublicSchemeHTTPS {
			return false
		}
	}
	return true
}
