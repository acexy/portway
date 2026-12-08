package protocol

// ConfigurationSyncStatus identifies the atomic combined configuration outcome.
type ConfigurationSyncStatus string

const (
	ConfigurationSyncStatusApplied  ConfigurationSyncStatus = "applied"
	ConfigurationSyncStatusRejected ConfigurationSyncStatus = "rejected"
)

// ConfigurationResourceKind identifies the rejected collection member.
type ConfigurationResourceKind string

const (
	ConfigurationResourceProxy   ConfigurationResourceKind = "proxy"
	ConfigurationResourceForward ConfigurationResourceKind = "forward"
)

// ConfigurationErrorCode identifies an atomic configuration rejection.
type ConfigurationErrorCode string

const (
	ConfigurationErrorProxyTypeNotAllowed   ConfigurationErrorCode = "proxy_type_not_allowed"
	ConfigurationErrorForwardTypeNotAllowed ConfigurationErrorCode = "forward_type_not_allowed"
)

// RetryPolicy reports the retry flag for known combined registration errors.
func (code ConfigurationErrorCode) RetryPolicy() (retryable, known bool) {
	switch code {
	case "session_inactive":
		return true, true
	case "invalid_request", "invalid_proxy", "invalid_forward", "port_conflict", "domain_conflict",
		"capacity_exceeded", "public_scheme_unavailable", "public_scheme_not_allowed",
		ConfigurationErrorProxyTypeNotAllowed, ConfigurationErrorForwardTypeNotAllowed,
		"remote_port_not_allowed", "domain_not_allowed", "client_limit_exceeded",
		"mirror_member_not_allowed", "forward_target_not_allowed", "forward_limit_exceeded":
		return false, true
	default:
		return false, false
	}
}

// ConfigurationError describes an atomic Proxy/Forward configuration rejection.
type ConfigurationError struct {
	Code         ConfigurationErrorCode    `json:"code"`
	Message      string                    `json:"message"`
	ResourceKind ConfigurationResourceKind `json:"resource_kind,omitempty"`
	ResourceName string                    `json:"resource_name,omitempty"`
	Retryable    bool                      `json:"retryable"`
}

// SyncConfiguration atomically declares complete Proxy and Forward sets.
type SyncConfiguration struct {
	Revision uint64               `json:"revision"`
	Proxies  []ProxyDeclaration   `json:"proxies"`
	Forwards []ForwardDeclaration `json:"forwards"`
}

// SyncConfigurationResult reports an atomic configuration result.
type SyncConfigurationResult struct {
	Revision uint64                  `json:"revision"`
	Status   ConfigurationSyncStatus `json:"status"`
	Proxies  []ProxyResult           `json:"proxies"`
	Forwards []ForwardResult         `json:"forwards"`
	Error    *ConfigurationError     `json:"error,omitempty"`
}
