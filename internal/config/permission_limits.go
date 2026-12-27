package config

import systemlimits "github.com/acexy/portway/internal/limits"

const (
	defaultMaxProxies            = 20
	defaultMaxTCPProxies         = 10
	defaultMaxUDPProxies         = 5
	defaultMaxHTTPProxies        = 10
	defaultMaxActiveLinks        = 100
	defaultMaxForwards           = 20
	defaultMaxTCPForwards        = 10
	defaultMaxUDPForwards        = 5
	defaultMaxActiveForwardLinks = 100

	hardMaxBindingsPerClient    = systemlimits.HardMaxBindingsPerClient
	hardMaxActiveLinksPerClient = systemlimits.HardMaxActiveLinksPerClient
)

// DefaultProxyPermissionLimits returns production-safe Proxy ceilings.
func DefaultProxyPermissionLimits() ProxyPermissionLimits {
	return ProxyPermissionLimits{
		MaxTotal: defaultMaxProxies, MaxTCP: defaultMaxTCPProxies,
		MaxUDP: defaultMaxUDPProxies, MaxHTTP: defaultMaxHTTPProxies,
		MaxLinks: defaultMaxActiveLinks,
	}
}

// DefaultForwardPermissionLimits returns production-safe Forward ceilings.
func DefaultForwardPermissionLimits() ForwardPermissionLimits {
	return ForwardPermissionLimits{
		MaxTotal: defaultMaxForwards, MaxTCP: defaultMaxTCPForwards,
		MaxUDP: defaultMaxUDPForwards, MaxLinks: defaultMaxActiveForwardLinks,
	}
}

// Only omitted child limits follow a smaller parent. An explicit zero or
// excessive value must reach validation unchanged.
func childLimit(value *int, fallback, parent int) int {
	if value != nil {
		return *value
	}
	return min(fallback, parent)
}

func (limits *ProxyPermissionLimits) UnmarshalYAML(decode func(any) error) error {
	var fields struct {
		Total int  `yaml:"max_total"`
		TCP   *int `yaml:"max_tcp"`
		UDP   *int `yaml:"max_udp"`
		HTTP  *int `yaml:"max_http"`
		Links int  `yaml:"max_links"`
	}
	fields.Total, fields.Links = limits.MaxTotal, limits.MaxLinks
	if err := decode(&fields); err != nil {
		return err
	}
	limits.MaxTotal, limits.MaxLinks = fields.Total, fields.Links
	limits.MaxTCP = childLimit(fields.TCP, limits.MaxTCP, fields.Total)
	limits.MaxUDP = childLimit(fields.UDP, limits.MaxUDP, fields.Total)
	limits.MaxHTTP = childLimit(fields.HTTP, limits.MaxHTTP, fields.Total)
	return nil
}

func (limits *ForwardPermissionLimits) UnmarshalYAML(decode func(any) error) error {
	var fields struct {
		Total int  `yaml:"max_total"`
		TCP   *int `yaml:"max_tcp"`
		UDP   *int `yaml:"max_udp"`
		Links int  `yaml:"max_links"`
	}
	fields.Total, fields.Links = limits.MaxTotal, limits.MaxLinks
	if err := decode(&fields); err != nil {
		return err
	}
	limits.MaxTotal, limits.MaxLinks = fields.Total, fields.Links
	limits.MaxTCP = childLimit(fields.TCP, limits.MaxTCP, fields.Total)
	limits.MaxUDP = childLimit(fields.UDP, limits.MaxUDP, fields.Total)
	return nil
}
