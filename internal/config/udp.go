package config

import (
	"errors"
	"fmt"
	"time"
)

// EffectiveForwardUDPConfig supplies defaults for programmatic Forward configurations.
func EffectiveForwardUDPConfig(configuration ForwardServerConfig) UDPConfig {
	if configuration.UDP == (ForwardUDPConfig{}) {
		return DefaultUDPConfig()
	}
	return UDPConfig(configuration.UDP)
}

const (
	udpDefaultAssociationIdleTimeout               = 60 * time.Second
	udpDefaultLinkWriteTimeout                     = 3 * time.Second
	udpDefaultMaxDatagramSize                      = 8 * 1024
	udpDefaultMaxAssociations                      = 4096
	udpDefaultMaxAssociationsPerClient             = 512
	udpDefaultMaxAssociationsPerProxy              = 256
	udpDefaultMaxAssociationsPerSourceIP           = 128
	udpDefaultMaxPendingAssociations               = 1024
	udpDefaultMaxPendingAssociationsPerClient      = 128
	udpDefaultMaxPendingAssociationsPerProxy       = 64
	udpDefaultMaxNewAssociationsPerSecond          = 1000
	udpDefaultMaxNewAssociationsPerSecondPerClient = 200
	udpDefaultMaxNewAssociationsPerSecondPerProxy  = 100
	udpDefaultMaxQueuedDatagramsPerAssociation     = 32
	udpDefaultMaxQueuedBytesPerAssociation         = 256 * 1024
	udpDefaultMaxQueuedBytes                       = 64 * 1024 * 1024

	udpMinAssociationIdleTimeout                = 5 * time.Second
	udpMaxAssociationIdleTimeout                = 10 * time.Minute
	udpMinLinkWriteTimeout                      = 100 * time.Millisecond
	udpMaxLinkWriteTimeout                      = 30 * time.Second
	udpHardMaxDatagramSize                      = 65507
	udpHardMaxAssociations                      = 4096
	udpHardMaxAssociationsPerClient             = 512
	udpHardMaxAssociationsPerProxy              = 256
	udpHardMaxAssociationsPerSourceIP           = 1024
	udpHardMaxPendingAssociations               = 1024
	udpHardMaxPendingAssociationsPerClient      = 128
	udpHardMaxPendingAssociationsPerProxy       = 64
	udpHardMaxNewAssociationsPerSecond          = 10000
	udpHardMaxNewAssociationsPerSecondPerClient = 2000
	udpHardMaxNewAssociationsPerSecondPerProxy  = 1000
	udpHardMaxQueuedDatagramsPerAssociation     = 256
	udpHardMaxQueuedBytesPerAssociation         = 4 * 1024 * 1024
	udpHardMaxQueuedBytes                       = 512 * 1024 * 1024
)

// UDPConfig holds normalized UDP runtime limits for either direction.
type UDPConfig struct {
	AssociationIdleTimeout               time.Duration
	LinkWriteTimeout                     time.Duration
	MaxDatagramSize                      int
	MaxAssociations                      int
	MaxAssociationsPerClient             int
	MaxAssociationsPerProxy              int
	MaxAssociationsPerSourceIP           int
	MaxPendingAssociations               int
	MaxPendingAssociationsPerClient      int
	MaxPendingAssociationsPerProxy       int
	MaxNewAssociationsPerSecond          int
	MaxNewAssociationsPerSecondPerClient int
	MaxNewAssociationsPerSecondPerProxy  int
	MaxQueuedDatagramsPerAssociation     int
	MaxQueuedBytesPerAssociation         int
	MaxQueuedBytes                       int
}

// DefaultUDPConfig returns production-safe UDP resource defaults.
func DefaultUDPConfig() UDPConfig {
	return UDPConfig{
		AssociationIdleTimeout:               udpDefaultAssociationIdleTimeout,
		LinkWriteTimeout:                     udpDefaultLinkWriteTimeout,
		MaxDatagramSize:                      udpDefaultMaxDatagramSize,
		MaxAssociations:                      udpDefaultMaxAssociations,
		MaxAssociationsPerClient:             udpDefaultMaxAssociationsPerClient,
		MaxAssociationsPerProxy:              udpDefaultMaxAssociationsPerProxy,
		MaxAssociationsPerSourceIP:           udpDefaultMaxAssociationsPerSourceIP,
		MaxPendingAssociations:               udpDefaultMaxPendingAssociations,
		MaxPendingAssociationsPerClient:      udpDefaultMaxPendingAssociationsPerClient,
		MaxPendingAssociationsPerProxy:       udpDefaultMaxPendingAssociationsPerProxy,
		MaxNewAssociationsPerSecond:          udpDefaultMaxNewAssociationsPerSecond,
		MaxNewAssociationsPerSecondPerClient: udpDefaultMaxNewAssociationsPerSecondPerClient,
		MaxNewAssociationsPerSecondPerProxy:  udpDefaultMaxNewAssociationsPerSecondPerProxy,
		MaxQueuedDatagramsPerAssociation:     udpDefaultMaxQueuedDatagramsPerAssociation,
		MaxQueuedBytesPerAssociation:         udpDefaultMaxQueuedBytesPerAssociation,
		MaxQueuedBytes:                       udpDefaultMaxQueuedBytes,
	}
}

func validateUDPConfig(configuration UDPConfig) error {
	return validateUDPLimits("proxies.udp", configuration, "max_per_proxy")
}

func validateUDPLimits(prefix string, configuration UDPConfig, resourceLimit string) error {
	if configuration.AssociationIdleTimeout < udpMinAssociationIdleTimeout ||
		configuration.AssociationIdleTimeout > udpMaxAssociationIdleTimeout {
		return fmt.Errorf(
			prefix+".association_idle_timeout must be between %s and %s",
			udpMinAssociationIdleTimeout,
			udpMaxAssociationIdleTimeout,
		)
	}
	if configuration.LinkWriteTimeout < udpMinLinkWriteTimeout ||
		configuration.LinkWriteTimeout > udpMaxLinkWriteTimeout {
		return fmt.Errorf(
			prefix+".link_write_timeout must be between %s and %s",
			udpMinLinkWriteTimeout,
			udpMaxLinkWriteTimeout,
		)
	}
	limits := []struct {
		name  string
		value int
		min   int
		max   int
	}{
		{"max_datagram_bytes", configuration.MaxDatagramSize, 1, udpHardMaxDatagramSize},
		{"associations.max_total", configuration.MaxAssociations, 1, udpHardMaxAssociations},
		{"associations.max_per_client", configuration.MaxAssociationsPerClient, 1, udpHardMaxAssociationsPerClient},
		{"associations." + resourceLimit, configuration.MaxAssociationsPerProxy, 1, udpHardMaxAssociationsPerProxy},
		{"associations.max_per_source_ip", configuration.MaxAssociationsPerSourceIP, 1, udpHardMaxAssociationsPerSourceIP},
		{"pending_associations.max_total", configuration.MaxPendingAssociations, 1, udpHardMaxPendingAssociations},
		{"pending_associations.max_per_client", configuration.MaxPendingAssociationsPerClient, 1, udpHardMaxPendingAssociationsPerClient},
		{"pending_associations." + resourceLimit, configuration.MaxPendingAssociationsPerProxy, 1, udpHardMaxPendingAssociationsPerProxy},
		{"new_associations_per_second.max_total", configuration.MaxNewAssociationsPerSecond, 1, udpHardMaxNewAssociationsPerSecond},
		{"new_associations_per_second.max_per_client", configuration.MaxNewAssociationsPerSecondPerClient, 1, udpHardMaxNewAssociationsPerSecondPerClient},
		{"new_associations_per_second." + resourceLimit, configuration.MaxNewAssociationsPerSecondPerProxy, 1, udpHardMaxNewAssociationsPerSecondPerProxy},
		{"queue.max_datagrams_per_association", configuration.MaxQueuedDatagramsPerAssociation, 1, udpHardMaxQueuedDatagramsPerAssociation},
		{"queue.max_bytes_per_association", configuration.MaxQueuedBytesPerAssociation, udpHardMaxDatagramSize, udpHardMaxQueuedBytesPerAssociation},
		{"queue.max_bytes", configuration.MaxQueuedBytes, udpHardMaxDatagramSize, udpHardMaxQueuedBytes},
	}
	for _, limit := range limits {
		if limit.value < limit.min || limit.value > limit.max {
			return fmt.Errorf(
				prefix+".%s must be between %d and %d",
				limit.name,
				limit.min,
				limit.max,
			)
		}
	}
	platformMaximum, err := platformUDPMaxDatagramSize()
	if err != nil {
		return fmt.Errorf("determine platform UDP datagram limit: %w", err)
	}
	if configuration.MaxDatagramSize > platformMaximum {
		return fmt.Errorf(
			prefix+".max_datagram_bytes %d exceeds platform UDP datagram limit %d",
			configuration.MaxDatagramSize,
			platformMaximum,
		)
	}
	if configuration.MaxAssociationsPerClient > configuration.MaxAssociations ||
		configuration.MaxAssociationsPerProxy > configuration.MaxAssociations ||
		configuration.MaxAssociationsPerSourceIP > configuration.MaxAssociations {
		return errors.New(prefix + ".associations sub-limits must not exceed associations.max_total")
	}
	if configuration.MaxPendingAssociationsPerClient > configuration.MaxPendingAssociations ||
		configuration.MaxPendingAssociationsPerProxy > configuration.MaxPendingAssociations {
		return errors.New(prefix + ".pending_associations sub-limits must not exceed pending_associations.max_total")
	}
	if configuration.MaxNewAssociationsPerSecondPerClient > configuration.MaxNewAssociationsPerSecond ||
		configuration.MaxNewAssociationsPerSecondPerProxy > configuration.MaxNewAssociationsPerSecond {
		return errors.New(prefix + ".new_associations_per_second sub-limits must not exceed new_associations_per_second.max_total")
	}
	if configuration.MaxQueuedBytesPerAssociation > configuration.MaxQueuedBytes {
		return errors.New(prefix + ".queue.max_bytes_per_association must not exceed queue.max_bytes")
	}
	return nil
}

// ValidateUDPConfig validates externally supplied UDP runtime limits.
func ValidateUDPConfig(configuration UDPConfig) error {
	return validateUDPConfig(configuration)
}
