// Package config loads and validates Portway configuration files.
package config

import (
	"regexp"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

// LogLevel selects the minimum severity emitted by the process logger.
type LogLevel string

const (
	// LogLevelTrace enables detailed protocol and lifecycle diagnostics.
	LogLevelTrace LogLevel = "trace"
	// LogLevelDebug enables debug, informational, warning, and error logs.
	LogLevelDebug LogLevel = "debug"
	// LogLevelInfo enables informational, warning, and error logs.
	LogLevelInfo LogLevel = "info"
	// LogLevelWarn enables warning and error logs.
	LogLevelWarn LogLevel = "warn"
	// LogLevelError enables only error logs.
	LogLevelError LogLevel = "error"
)

const (
	generatedTokenBytes         = 32
	generatedClientIDBytes      = 16
	maxConfigurationFileBytes   = 4 * 1024 * 1024
	maxAuthenticationFiles      = 4096
	maxAuthenticationFileBytes  = 4 * 1024 * 1024
	maxAuthenticationTotalBytes = 64 * 1024 * 1024
)

var clientIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
var resourceNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var httpHeaderNamePattern = regexp.MustCompile(
	"^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$",
)

// ClientAuthenticationConfig configures the client credential.
type ClientAuthenticationConfig struct {
	// ClientID identifies the authenticated client. Shared clients may omit it.
	ClientID string `yaml:"client_id"`
	// Token selects and proves the server-owned authentication record.
	Token string `yaml:"token"`
}

// SharedAuthenticationConfig enables a single shared identity only by explicit opt-in.
type SharedAuthenticationConfig struct {
	Enabled bool   `yaml:"enabled"`
	Token   string `yaml:"token,omitempty"`
}

// ServerAuthenticationConfig configures independent authentication sources.
type ServerAuthenticationConfig struct {
	Shared             SharedAuthenticationConfig `yaml:"shared"`
	GovernedClientsDir string                     `yaml:"governed_clients_dir"`
	ManagedClientsDir  string                     `yaml:"managed_clients_dir"`
}

// PortRange is one inclusive TCP or UDP port range.
type PortRange struct {
	Start uint16
	End   uint16
}

// VNetPortPermissions defines the TCP and UDP ports exposed by one VNet node.
type VNetPortPermissions struct {
	TCP PortList `yaml:"tcp,omitempty"`
	UDP PortList `yaml:"udp,omitempty"`
}

// VNetNodeConfig assigns one managed client a stable virtual address.
type VNetNodeConfig struct {
	ClientID string              `yaml:"client_id"`
	IP       string              `yaml:"ip"`
	Ports    VNetPortPermissions `yaml:"ports"`
}

// VirtualNetworkConfig configures the managed-only IPv4 virtual network.
type VirtualNetworkConfig struct {
	Enabled        bool                `yaml:"enabled"`
	NetworkMode    VNetNetworkMode     `yaml:"delivery_mode"`
	CIDR           string              `yaml:"cidr"`
	ServerIP       string              `yaml:"server_ip"`
	PacketChannels int                 `yaml:"packet_channels"`
	ServerPorts    VNetPortPermissions `yaml:"server_ports"`
	Nodes          []VNetNodeConfig    `yaml:"nodes,omitempty"`
}

// VNetNetworkMode selects how inbound traffic reaches services on a VNet node.
type VNetNetworkMode string

const (
	VNetNetworkModeTUN      VNetNetworkMode = "tun"
	VNetNetworkModeLoopback VNetNetworkMode = "loopback"
)

// ForwardIPRule binds one target network to its permitted protocol ports.
type ForwardIPRule struct {
	CIDR string   `yaml:"cidr"`
	TCP  PortList `yaml:"tcp,omitempty"`
	UDP  PortList `yaml:"udp,omitempty"`
}

// ForwardRules narrows the server-wide Forward target allowlist.
type ForwardRules struct {
	Rules []ForwardIPRule `yaml:"rules"`
}

// HTTPPermission configures authorized exact or single-label wildcard domains.
type HTTPPermission struct {
	Schemes []protocol.HTTPPublicScheme `yaml:"schemes"`
	Domains []string                    `yaml:"domains"`
}

// ProxyPermissionLimits configures per-client Proxy resource ceilings.
type ProxyPermissionLimits struct {
	MaxTotal int `yaml:"max_total"`
	MaxTCP   int `yaml:"max_tcp"`
	MaxUDP   int `yaml:"max_udp"`
	MaxHTTP  int `yaml:"max_http"`
	MaxLinks int `yaml:"max_links"`
}

// ForwardPermissionLimits configures per-client Forward resource ceilings.
type ForwardPermissionLimits struct {
	MaxTotal int `yaml:"max_total"`
	MaxTCP   int `yaml:"max_tcp"`
	MaxUDP   int `yaml:"max_udp"`
	MaxLinks int `yaml:"max_links"`
}

// GovernedProxyPermissions restricts client-declared public Proxies.
type GovernedProxyPermissions struct {
	TCP    PortList              `yaml:"tcp,omitempty"`
	UDP    PortList              `yaml:"udp,omitempty"`
	HTTP   *HTTPPermission       `yaml:"http"`
	Limits ProxyPermissionLimits `yaml:"limits"`
}

// GovernedForwardPermissions restricts client-declared Forwards.
type GovernedForwardPermissions struct {
	Rules  []ForwardIPRule         `yaml:"rules"`
	Limits ForwardPermissionLimits `yaml:"limits"`
}

// GovernedPermissions separates both traffic directions.
type GovernedPermissions struct {
	Proxies  GovernedProxyPermissions   `yaml:"proxies"`
	Forwards GovernedForwardPermissions `yaml:"forwards"`
}

// ManagedRestrictions optionally narrows server-owned Forward targets.
type ManagedRestrictions struct {
	Forwards ForwardRules `yaml:"forwards"`
}

// GovernedClientConfig defines one independently authenticated governed client.
type GovernedClientConfig struct {
	Authentication ClientAuthenticationConfig `yaml:"authentication"`
	Permissions    GovernedPermissions        `yaml:"permissions"`
}

// ManagedConfiguration is the complete server-owned client proxy generation.
type ManagedConfiguration struct {
	Revision uint64          `yaml:"revision"`
	Proxies  []ProxyConfig   `yaml:"proxies"`
	Forwards []ForwardConfig `yaml:"forwards"`
}

// ManagedClientConfig defines one independently authenticated managed client.
type ManagedClientConfig struct {
	Authentication ClientAuthenticationConfig `yaml:"authentication"`
	Restrictions   ManagedRestrictions        `yaml:"restrictions"`
	Configuration  ManagedConfiguration       `yaml:"configuration"`
}

// QUICClientTransportConfig configures the client side of the QUIC transport.
type QUICClientTransportConfig struct {
	ServerName string `yaml:"server_name"`
	CAFile     string `yaml:"ca_file"`
}

// ClientTransportConfig selects and configures one client transport.
type ClientTransportConfig struct {
	Type          transport.Type            `yaml:"type"`
	ServerAddress string                    `yaml:"server_address"`
	QUIC          QUICClientTransportConfig `yaml:"quic"`
}

// QUICServerTransportConfig configures the server side of the QUIC transport.
type QUICServerTransportConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// ServerTransportConfig selects and configures one server transport.
type ServerTransportConfig struct {
	Type          transport.Type            `yaml:"type"`
	ListenAddress string                    `yaml:"listen_address"`
	QUIC          QUICServerTransportConfig `yaml:"quic"`
}

// EndpointConfig identifies one client-side IP endpoint.
type EndpointConfig struct {
	IP   string `yaml:"ip"`
	Port uint16 `yaml:"port"`
}

// ProxyPublicConfig identifies one public Proxy endpoint or HTTP route.
type ProxyPublicConfig struct {
	Port    uint16                      `yaml:"port"`
	Domain  string                      `yaml:"domain"`
	Schemes []protocol.HTTPPublicScheme `yaml:"schemes"`
}

// ProxyConfig describes one client-side Proxy.
type ProxyConfig struct {
	Name   string             `yaml:"name"`
	Type   protocol.ProxyType `yaml:"type"`
	Local  EndpointConfig     `yaml:"local"`
	Public ProxyPublicConfig  `yaml:"public"`
}

// ClientConfig contains the complete client configuration.
type ClientConfig struct {
	Transport      ClientTransportConfig      `yaml:"transport"`
	LogLevel       LogLevel                   `yaml:"log_level"`
	Authentication ClientAuthenticationConfig `yaml:"authentication"`
	Proxies        []ProxyConfig              `yaml:"proxies"`
	Forwards       []ForwardConfig            `yaml:"forwards"`
}

// ForwardConfig describes one client-side listener and server-side target.
type ForwardConfig struct {
	Name   string               `yaml:"name"`
	Type   protocol.ForwardType `yaml:"type"`
	Listen EndpointConfig       `yaml:"listen"`
	Target EndpointConfig       `yaml:"target"`
}

// HTTPSCertificateConfig maps SNI names to one public HTTPS certificate pair.
type HTTPSCertificateConfig struct {
	Domains  []string `yaml:"domains"`
	CertFile string   `yaml:"cert_file"`
	KeyFile  string   `yaml:"key_file"`
}

// HTTPSConfig configures the public HTTPS SNI certificate set.
type HTTPSConfig struct {
	ListenAddress string                   `yaml:"listen_address"`
	Certificates  []HTTPSCertificateConfig `yaml:"certificates,omitempty"`
}

// HTTPListeners selects the public entry points independently of shared policy.
type HTTPListeners struct {
	HTTP  HTTPListenerConfig `yaml:"http"`
	HTTPS HTTPSConfig        `yaml:"https"`
}

// HTTPListenerConfig configures the plain HTTP listener.
type HTTPListenerConfig struct {
	ListenAddress string `yaml:"listen_address"`
}

// HTTPProxyConfig owns both listeners and their shared request policy.
type HTTPProxyConfig struct {
	Listeners  HTTPListeners `yaml:"listeners"`
	HTTPConfig `yaml:",inline"`
}

// ServerProxyConfig groups every server-owned public Proxy runtime setting.
type ServerProxyConfig struct {
	BindIP string            `yaml:"bind_ip"`
	HTTP   HTTPProxyConfig   `yaml:"http"`
	UDP    UDPConfig         `yaml:"udp"`
	Mirror ProxyMirrorConfig `yaml:"mirror"`
}

// ProxyMirrorGroupConfig defines one server-owned TCP or UDP mirror group.
type ProxyMirrorGroupConfig struct {
	Name            string                  `yaml:"name"`
	Type            protocol.ProxyType      `yaml:"type"`
	Public          ProxyMirrorPublicConfig `yaml:"public"`
	PrimaryClientID string                  `yaml:"primary_client_id"`
	ClientIDs       []string                `yaml:"client_ids"`
}

// ProxyMirrorPublicConfig defines the public ports shared by one mirror group.
type ProxyMirrorPublicConfig struct {
	PortRanges PortList `yaml:"ports"`
}

// Ports expands the configured inclusive ranges into concrete listener ports.
func (configuration ProxyMirrorPublicConfig) Ports() []uint16 {
	ports := make([]uint16, 0)
	for _, portRange := range configuration.PortRanges {
		for port := uint32(portRange.Start); port <= uint32(portRange.End); port++ {
			ports = append(ports, uint16(port))
		}
	}
	return ports
}

// ProxyMirrorConfig separates Governed and Managed mirror authorization.
type ProxyMirrorConfig struct {
	Governed []ProxyMirrorGroupConfig `yaml:"governed,omitempty"`
	Managed  []ProxyMirrorGroupConfig `yaml:"managed,omitempty"`
}

// SecurityConfig configures server-side source filtering.
type SecurityConfig struct {
	IPDenyFile         string `yaml:"ip_deny_file"`
	HTTPSourceIPHeader string `yaml:"http_source_ip_header"`
}

// OperationsConfig configures the optional local operations HTTP listener.
type OperationsConfig struct {
	ListenAddress string `yaml:"listen_address"`
}

// ServerConfig contains the complete server configuration.
type ServerConfig struct {
	Transport      ServerTransportConfig      `yaml:"transport"`
	Proxies        ServerProxyConfig          `yaml:"proxies"`
	Security       SecurityConfig             `yaml:"security"`
	Operations     OperationsConfig           `yaml:"operations"`
	Forwards       ForwardServerConfig        `yaml:"forwards"`
	VirtualNetwork VirtualNetworkConfig       `yaml:"virtual_network"`
	LogLevel       LogLevel                   `yaml:"log_level"`
	Authentication ServerAuthenticationConfig `yaml:"authentication"`
	// SourcePath is the main file used for server hot reload.
	SourcePath string `yaml:"-"`
	// SourceDigest identifies the complete main and authentication file generation.
	SourceDigest string `yaml:"-"`
	// Generation increments for every published semantic configuration change.
	Generation uint64 `yaml:"-"`
	// SharedTokenGenerated reports that an empty source value was generated at startup.
	SharedTokenGenerated bool `yaml:"-"`
	// GovernedClients and ManagedClients are validated immutable source records.
	GovernedClients map[string]GovernedClientConfig `yaml:"-"`
	ManagedClients  map[string]ManagedClientConfig  `yaml:"-"`
}

// ForwardServerConfig configures the server-wide Forward safety boundary.
type ForwardServerConfig struct {
	Enabled bool             `yaml:"enabled"`
	Rules   []ForwardIPRule  `yaml:"rules,omitempty"`
	UDP     ForwardUDPConfig `yaml:"udp"`
}
