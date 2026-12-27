package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/acexy/portway/internal/transport"
)

// EnsureClientID generates a process-scoped client ID when none is configured.
func EnsureClientID(configuration *ClientConfig) (string, bool, error) {
	if configuration.Authentication.ClientID != "" {
		return configuration.Authentication.ClientID, false, nil
	}

	randomBytes := make([]byte, generatedClientIDBytes)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", false, fmt.Errorf("generate client ID: %w", err)
	}

	clientID := "pw_c_" + base64.RawURLEncoding.EncodeToString(randomBytes)
	configuration.Authentication.ClientID = clientID
	return clientID, true, nil
}

// DefaultClient returns the client defaults applied before decoding a configuration file.
func DefaultClient() ClientConfig {
	return ClientConfig{
		Transport: ClientTransportConfig{
			Type:          transport.TypeTCP,
			ServerAddress: "127.0.0.1:7000",
		},
		LogLevel: LogLevelInfo,
	}
}

// DefaultServer returns the server defaults applied before decoding a configuration file.
func DefaultServer() ServerConfig {
	return ServerConfig{
		Transport: ServerTransportConfig{
			Type:          transport.TypeTCP,
			ListenAddress: "0.0.0.0:7000",
		},
		Proxies: ServerProxyConfig{
			BindIP: "0.0.0.0",
			HTTP: HTTPProxyConfig{HTTPConfig: HTTPConfig{
				Timeouts: HTTPTimeouts{
					ReadHeaderTimeout:       httpDefaultReadHeaderTimeout,
					RequestBodyTimeout:      0,
					PublicIdleTimeout:       time.Minute,
					BackendIdleTimeout:      httpDefaultBackendIdleTimeout,
					GracefulShutdownTimeout: httpDefaultGracefulShutdownTimeout,
				},
				Limits: HTTPLimits{
					MaxHeaderBytes:                     httpDefaultMaxHeaderBytes,
					MaxRequestBodyBytes:                0,
					MaxConcurrentRequests:              httpDefaultMaxConcurrentRequests,
					MaxConcurrentRequestsPerClient:     httpDefaultMaxConcurrentRequestsPerClient,
					MaxConcurrentRequestsPerDomain:     httpDefaultMaxConcurrentRequestsPerDomain,
					MaxBackendConnections:              httpDefaultMaxBackendConnections,
					MaxIdleConnectionsPerDomain:        httpDefaultMaxIdleConnectionsPerDomain,
					MaxUpgradeConnections:              httpDefaultMaxUpgradeConnections,
					MaxUpgradeConnectionsPerClient:     httpDefaultMaxUpgradeConnectionsPerClient,
					MaxUpgradeConnectionsPerDomain:     httpDefaultMaxUpgradeConnectionsPerDomain,
					MaxConcurrentHTTP2StreamsPerDomain: httpDefaultMaxConcurrentHTTP2StreamsPerDomain,
				},
			}},
			UDP: DefaultUDPConfig(),
		},
		Forwards: ForwardServerConfig{UDP: ForwardUDPConfig(DefaultUDPConfig())},
		VirtualNetwork: VirtualNetworkConfig{
			NetworkMode:    VNetNetworkModeTUN,
			CIDR:           "172.20.0.0/16",
			ServerIP:       "172.20.0.1",
			PacketChannels: 4,
		},
		LogLevel: LogLevelInfo,
	}
}

// NeedsGeneratedSharedToken distinguishes an empty entry from disabled Shared authentication.
func (authentication ServerAuthenticationConfig) NeedsGeneratedSharedToken() bool {
	return authentication.Shared.Enabled && authentication.Shared.Token == ""
}

// EnsureServerToken resolves the effective Shared credential once at startup.
func EnsureServerToken(configuration *ServerConfig) (string, bool, error) {
	if !configuration.Authentication.NeedsGeneratedSharedToken() {
		return configuration.Authentication.Shared.Token, false, nil
	}

	token, err := GenerateToken()
	if err != nil {
		return "", false, err
	}
	configuration.Authentication.Shared.Token = token
	configuration.SharedTokenGenerated = true
	return token, true, nil
}

// GenerateToken returns the canonical encoding of 256 bits from crypto/rand.
func GenerateToken() (string, error) {
	randomBytes := make([]byte, generatedTokenBytes)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(randomBytes), nil
}
