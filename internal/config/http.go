package config

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// HTTPConfig configures the public HTTP server and its bounded resources.
type HTTPConfig struct {
	Timeouts HTTPTimeouts `yaml:"timeouts"`
	Limits   HTTPLimits   `yaml:"limits"`
}

// HTTPTimeouts applies to both public listeners and their backend connections.
type HTTPTimeouts struct {
	ReadHeaderTimeout       time.Duration `yaml:"read_header_timeout"`
	RequestBodyTimeout      time.Duration `yaml:"request_body_timeout"`
	PublicIdleTimeout       time.Duration `yaml:"public_idle_timeout"`
	GracefulShutdownTimeout time.Duration `yaml:"graceful_shutdown_timeout"`
	BackendIdleTimeout      time.Duration `yaml:"backend_idle_timeout"`
	ResponseHeaderTimeout   time.Duration `yaml:"response_header_timeout"`
	UpgradeIdleTimeout      time.Duration `yaml:"upgrade_idle_timeout"`
}

// HTTPLimits bounds shared HTTP resources and per-domain pools.
type HTTPLimits struct {
	MaxHeaderBytes                     int   `yaml:"max_header_bytes"`
	MaxRequestBodyBytes                int64 `yaml:"max_request_body_bytes"`
	MaxConcurrentRequests              int   `yaml:"max_concurrent_requests"`
	MaxConcurrentRequestsPerClient     int   `yaml:"max_concurrent_requests_per_client"`
	MaxConcurrentRequestsPerDomain     int   `yaml:"max_concurrent_requests_per_domain"`
	MaxBackendConnections              int   `yaml:"max_backend_connections"`
	MaxIdleConnectionsPerDomain        int   `yaml:"max_idle_connections_per_domain"`
	MaxUpgradeConnections              int   `yaml:"max_upgrade_connections"`
	MaxUpgradeConnectionsPerClient     int   `yaml:"max_upgrade_connections_per_client"`
	MaxUpgradeConnectionsPerDomain     int   `yaml:"max_upgrade_connections_per_domain"`
	MaxConcurrentHTTP2StreamsPerDomain int   `yaml:"max_concurrent_http2_streams_per_domain"`
}

func validateHTTPConfig(configuration HTTPConfig) error {
	if configuration.Timeouts.GracefulShutdownTimeout <= 0 ||
		configuration.Timeouts.GracefulShutdownTimeout > httpHardMaxGracefulShutdownTimeout {
		return fmt.Errorf("proxies.http.timeouts.graceful_shutdown_timeout must be greater than zero and at most %s", httpHardMaxGracefulShutdownTimeout)
	}
	for name, value := range map[string]time.Duration{
		"read_header_timeout":     configuration.Timeouts.ReadHeaderTimeout,
		"request_body_timeout":    configuration.Timeouts.RequestBodyTimeout,
		"public_idle_timeout":     configuration.Timeouts.PublicIdleTimeout,
		"backend_idle_timeout":    configuration.Timeouts.BackendIdleTimeout,
		"response_header_timeout": configuration.Timeouts.ResponseHeaderTimeout,
		"upgrade_idle_timeout":    configuration.Timeouts.UpgradeIdleTimeout,
	} {
		maximum := httpHardMaxBusinessTimeout
		if name == "read_header_timeout" {
			maximum = httpHardMaxReadHeaderTimeout
		} else if name == "upgrade_idle_timeout" {
			maximum = httpHardMaxUpgradeIdleTimeout
		}
		if value < 0 || value > maximum {
			return fmt.Errorf("proxies.http.timeouts.%s must be zero or at most %s", name, maximum)
		}
	}
	if configuration.Limits.MaxRequestBodyBytes < 0 ||
		configuration.Limits.MaxRequestBodyBytes > httpHardMaxRequestBodyBytes {
		return fmt.Errorf(
			"proxies.http.limits.max_request_body_bytes must be zero or at most %d",
			httpHardMaxRequestBodyBytes,
		)
	}
	limits := []struct {
		name  string
		value int
		max   int
	}{
		{"max_header_bytes", configuration.Limits.MaxHeaderBytes, httpHardMaxHeaderBytes},
		{"max_concurrent_requests", configuration.Limits.MaxConcurrentRequests, httpHardMaxConcurrentRequests},
		{"max_concurrent_requests_per_client", configuration.Limits.MaxConcurrentRequestsPerClient, httpHardMaxConcurrentRequestsPerClient},
		{"max_concurrent_requests_per_domain", configuration.Limits.MaxConcurrentRequestsPerDomain, httpHardMaxConcurrentRequestsPerDomain},
		{"max_backend_connections", configuration.Limits.MaxBackendConnections, httpHardMaxBackendConnections},
		{"max_idle_connections_per_domain", configuration.Limits.MaxIdleConnectionsPerDomain, httpHardMaxIdleConnectionsPerDomain},
		{"max_upgrade_connections", configuration.Limits.MaxUpgradeConnections, httpHardMaxUpgradeConnections},
		{"max_upgrade_connections_per_client", configuration.Limits.MaxUpgradeConnectionsPerClient, httpHardMaxUpgradeConnectionsPerClient},
		{"max_upgrade_connections_per_domain", configuration.Limits.MaxUpgradeConnectionsPerDomain, httpHardMaxUpgradeConnectionsPerDomain},
		{"max_concurrent_http2_streams_per_domain", configuration.Limits.MaxConcurrentHTTP2StreamsPerDomain, httpHardMaxConcurrentHTTP2StreamsPerDomain},
	}
	for _, limit := range limits {
		if limit.value <= 0 || limit.value > limit.max {
			return fmt.Errorf("proxies.http.limits.%s must be greater than zero and at most %d", limit.name, limit.max)
		}
	}
	if configuration.Limits.MaxConcurrentHTTP2StreamsPerDomain > configuration.Limits.MaxConcurrentRequestsPerDomain {
		return errors.New("proxies.http.limits.max_concurrent_http2_streams_per_domain must not exceed max_concurrent_requests_per_domain")
	}
	if configuration.Limits.MaxConcurrentRequestsPerClient > configuration.Limits.MaxConcurrentRequests ||
		configuration.Limits.MaxConcurrentRequestsPerDomain > configuration.Limits.MaxConcurrentRequests ||
		configuration.Limits.MaxIdleConnectionsPerDomain > configuration.Limits.MaxBackendConnections ||
		configuration.Limits.MaxUpgradeConnectionsPerClient > configuration.Limits.MaxUpgradeConnections ||
		configuration.Limits.MaxUpgradeConnectionsPerDomain > configuration.Limits.MaxUpgradeConnections {
		return errors.New("proxies.http.limits per-client and per-domain limits must not exceed their global limits")
	}
	return nil
}

// ValidateHTTPDomain validates a canonical HTTP proxy domain.
func ValidateHTTPDomain(domain string) error {
	if domain == "" || len(domain) > 253 || domain != strings.ToLower(domain) ||
		strings.HasSuffix(domain, ".") || net.ParseIP(domain) != nil ||
		strings.ContainsAny(domain, ":/*") {
		return errors.New("must be a canonical lowercase ASCII DNS name without port, path, wildcard, or trailing dot")
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("contains an invalid DNS label")
		}
		for _, character := range label {
			if character > 127 ||
				!((character >= 'a' && character <= 'z') ||
					(character >= '0' && character <= '9') ||
					character == '-') {
				return errors.New("contains an invalid DNS label")
			}
		}
	}
	return nil
}
