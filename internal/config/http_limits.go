package config

import "time"

const (
	httpDefaultReadHeaderTimeout                  = 10 * time.Second
	httpDefaultBackendIdleTimeout                 = 90 * time.Second
	httpDefaultGracefulShutdownTimeout            = 30 * time.Second
	httpDefaultMaxHeaderBytes                     = 64 * 1024
	httpDefaultMaxConcurrentRequests              = 4096
	httpDefaultMaxConcurrentRequestsPerClient     = 512
	httpDefaultMaxConcurrentRequestsPerDomain     = 256
	httpDefaultMaxBackendConnections              = 1024
	httpDefaultMaxIdleConnectionsPerDomain        = 32
	httpDefaultMaxUpgradeConnections              = 1024
	httpDefaultMaxUpgradeConnectionsPerClient     = 128
	httpDefaultMaxUpgradeConnectionsPerDomain     = 64
	httpDefaultMaxConcurrentHTTP2StreamsPerDomain = 128

	httpHardMaxReadHeaderTimeout               = 60 * time.Second
	httpHardMaxGracefulShutdownTimeout         = 2 * time.Minute
	httpHardMaxBusinessTimeout                 = 10 * time.Minute
	httpHardMaxUpgradeIdleTimeout              = 24 * time.Hour
	httpHardMaxHeaderBytes                     = 1024 * 1024
	httpHardMaxRequestBodyBytes                = 1024 * 1024 * 1024
	httpHardMaxConcurrentRequests              = 16384
	httpHardMaxConcurrentRequestsPerClient     = 2048
	httpHardMaxConcurrentRequestsPerDomain     = 1024
	httpHardMaxBackendConnections              = 4096
	httpHardMaxIdleConnectionsPerDomain        = 128
	httpHardMaxUpgradeConnections              = 4096
	httpHardMaxUpgradeConnectionsPerClient     = 512
	httpHardMaxUpgradeConnectionsPerDomain     = 256
	httpHardMaxConcurrentHTTP2StreamsPerDomain = 256
)

// UnmarshalYAML preserves the distinction between omitted and explicit sub-limits.
func (limits *HTTPLimits) UnmarshalYAML(decode func(any) error) error {
	var fields struct {
		HeaderBytes       int   `yaml:"max_header_bytes"`
		BodyBytes         int64 `yaml:"max_request_body_bytes"`
		Requests          int   `yaml:"max_concurrent_requests"`
		RequestsPerClient *int  `yaml:"max_concurrent_requests_per_client"`
		RequestsPerDomain *int  `yaml:"max_concurrent_requests_per_domain"`
		Backend           int   `yaml:"max_backend_connections"`
		IdlePerDomain     *int  `yaml:"max_idle_connections_per_domain"`
		Upgrades          int   `yaml:"max_upgrade_connections"`
		UpgradesPerClient *int  `yaml:"max_upgrade_connections_per_client"`
		UpgradesPerDomain *int  `yaml:"max_upgrade_connections_per_domain"`
		StreamsPerDomain  *int  `yaml:"max_concurrent_http2_streams_per_domain"`
	}
	fields.HeaderBytes, fields.BodyBytes = limits.MaxHeaderBytes, limits.MaxRequestBodyBytes
	fields.Requests, fields.Backend = limits.MaxConcurrentRequests, limits.MaxBackendConnections
	fields.Upgrades = limits.MaxUpgradeConnections
	if err := decode(&fields); err != nil {
		return err
	}
	limits.MaxHeaderBytes, limits.MaxRequestBodyBytes = fields.HeaderBytes, fields.BodyBytes
	limits.MaxConcurrentRequests, limits.MaxBackendConnections = fields.Requests, fields.Backend
	limits.MaxUpgradeConnections = fields.Upgrades
	limits.MaxConcurrentRequestsPerClient = childLimit(fields.RequestsPerClient, limits.MaxConcurrentRequestsPerClient, fields.Requests)
	limits.MaxConcurrentRequestsPerDomain = childLimit(fields.RequestsPerDomain, limits.MaxConcurrentRequestsPerDomain, fields.Requests)
	limits.MaxConcurrentHTTP2StreamsPerDomain = childLimit(fields.StreamsPerDomain,
		limits.MaxConcurrentHTTP2StreamsPerDomain, limits.MaxConcurrentRequestsPerDomain)
	limits.MaxIdleConnectionsPerDomain = childLimit(fields.IdlePerDomain, limits.MaxIdleConnectionsPerDomain, fields.Backend)
	limits.MaxUpgradeConnectionsPerClient = childLimit(fields.UpgradesPerClient, limits.MaxUpgradeConnectionsPerClient, fields.Upgrades)
	limits.MaxUpgradeConnectionsPerDomain = childLimit(fields.UpgradesPerDomain, limits.MaxUpgradeConnectionsPerDomain, fields.Upgrades)
	return nil
}
