package config

import "time"

// ForwardUDPConfig has a distinct YAML scope. The runtime uses the same
// comparable UDPConfig in both directions, including across hot reloads.
type ForwardUDPConfig UDPConfig

type udpCounts struct {
	MaxTotal      int  `yaml:"max_total"`
	MaxPerClient  *int `yaml:"max_per_client"`
	MaxPerProxy   *int `yaml:"max_per_proxy,omitempty"`
	MaxPerForward *int `yaml:"max_per_forward,omitempty"`
}

type udpSettings struct {
	AssociationIdleTimeout time.Duration `yaml:"association_idle_timeout"`
	LinkWriteTimeout       time.Duration `yaml:"link_write_timeout"`
	MaxDatagramBytes       int           `yaml:"max_datagram_bytes"`
	Associations           struct {
		Counts         udpCounts `yaml:",inline"`
		MaxPerSourceIP *int      `yaml:"max_per_source_ip"`
	} `yaml:"associations"`
	Pending udpCounts `yaml:"pending_associations"`
	Rate    udpCounts `yaml:"new_associations_per_second"`
	Queue   struct {
		MaxBytes                   int  `yaml:"max_bytes"`
		MaxDatagramsPerAssociation int  `yaml:"max_datagrams_per_association"`
		MaxBytesPerAssociation     *int `yaml:"max_bytes_per_association"`
	} `yaml:"queue"`
}

func (configuration *UDPConfig) UnmarshalYAML(decode func(any) error) error {
	return configuration.decodeSettings(decode, false)
}

func (configuration *ForwardUDPConfig) UnmarshalYAML(decode func(any) error) error {
	if err := (*UDPConfig)(configuration).decodeSettings(decode, true); err != nil {
		return err
	}
	// The zero struct is reserved for programmatic defaults, never for explicit YAML.
	if *configuration == (ForwardUDPConfig{}) {
		return yamlFieldError("forwards.udp limits must be positive")
	}
	return nil
}

func (configuration UDPConfig) settings() udpSettings {
	var fields udpSettings
	fields.AssociationIdleTimeout = configuration.AssociationIdleTimeout
	fields.LinkWriteTimeout = configuration.LinkWriteTimeout
	fields.MaxDatagramBytes = configuration.MaxDatagramSize
	fields.Associations.Counts.MaxTotal = configuration.MaxAssociations
	fields.Pending.MaxTotal = configuration.MaxPendingAssociations
	fields.Rate.MaxTotal = configuration.MaxNewAssociationsPerSecond
	fields.Queue.MaxBytes = configuration.MaxQueuedBytes
	fields.Queue.MaxDatagramsPerAssociation = configuration.MaxQueuedDatagramsPerAssociation
	return fields
}

func (configuration *UDPConfig) decodeSettings(decode func(any) error, forward bool) error {
	fields := configuration.settings()
	if err := decode(&fields); err != nil {
		return err
	}
	for _, group := range []*udpCounts{&fields.Associations.Counts, &fields.Pending, &fields.Rate} {
		if forward {
			if group.MaxPerProxy != nil {
				return yamlFieldError("forwards.udp does not accept max_per_proxy")
			}
			group.MaxPerProxy = group.MaxPerForward
		} else if group.MaxPerForward != nil {
			return yamlFieldError("proxies.udp does not accept max_per_forward")
		}
	}
	configuration.AssociationIdleTimeout = fields.AssociationIdleTimeout
	configuration.LinkWriteTimeout = fields.LinkWriteTimeout
	configuration.MaxDatagramSize = fields.MaxDatagramBytes
	configuration.MaxAssociations = fields.Associations.Counts.MaxTotal
	configuration.MaxAssociationsPerClient = childLimit(
		fields.Associations.Counts.MaxPerClient, configuration.MaxAssociationsPerClient, configuration.MaxAssociations,
	)
	configuration.MaxAssociationsPerProxy = childLimit(
		fields.Associations.Counts.MaxPerProxy, configuration.MaxAssociationsPerProxy, configuration.MaxAssociations,
	)
	configuration.MaxAssociationsPerSourceIP = childLimit(
		fields.Associations.MaxPerSourceIP, configuration.MaxAssociationsPerSourceIP, configuration.MaxAssociations,
	)
	configuration.MaxPendingAssociations = fields.Pending.MaxTotal
	configuration.MaxPendingAssociationsPerClient = childLimit(
		fields.Pending.MaxPerClient, configuration.MaxPendingAssociationsPerClient, configuration.MaxPendingAssociations,
	)
	configuration.MaxPendingAssociationsPerProxy = childLimit(
		fields.Pending.MaxPerProxy, configuration.MaxPendingAssociationsPerProxy, configuration.MaxPendingAssociations,
	)
	configuration.MaxNewAssociationsPerSecond = fields.Rate.MaxTotal
	configuration.MaxNewAssociationsPerSecondPerClient = childLimit(
		fields.Rate.MaxPerClient, configuration.MaxNewAssociationsPerSecondPerClient, configuration.MaxNewAssociationsPerSecond,
	)
	configuration.MaxNewAssociationsPerSecondPerProxy = childLimit(
		fields.Rate.MaxPerProxy, configuration.MaxNewAssociationsPerSecondPerProxy, configuration.MaxNewAssociationsPerSecond,
	)
	configuration.MaxQueuedBytes = fields.Queue.MaxBytes
	configuration.MaxQueuedDatagramsPerAssociation = fields.Queue.MaxDatagramsPerAssociation
	configuration.MaxQueuedBytesPerAssociation = childLimit(
		fields.Queue.MaxBytesPerAssociation, configuration.MaxQueuedBytesPerAssociation, configuration.MaxQueuedBytes,
	)
	return nil
}

// ProxySettings exposes the same field paths for restart diagnostics as for YAML.
func (configuration UDPConfig) ProxySettings() udpSettings {
	return configuration.fileSettings(false)
}

func (configuration UDPConfig) MarshalYAML() (any, error) {
	return configuration.fileSettings(false), nil
}

func (configuration ForwardUDPConfig) MarshalYAML() (any, error) {
	return UDPConfig(configuration).fileSettings(true), nil
}

func (configuration UDPConfig) fileSettings(forward bool) udpSettings {
	fields := configuration.settings()
	fields.Associations.Counts.MaxPerClient = &configuration.MaxAssociationsPerClient
	fields.Associations.MaxPerSourceIP = &configuration.MaxAssociationsPerSourceIP
	fields.Pending.MaxPerClient = &configuration.MaxPendingAssociationsPerClient
	fields.Rate.MaxPerClient = &configuration.MaxNewAssociationsPerSecondPerClient
	fields.Queue.MaxBytesPerAssociation = &configuration.MaxQueuedBytesPerAssociation
	if forward {
		fields.Associations.Counts.MaxPerForward = &configuration.MaxAssociationsPerProxy
		fields.Pending.MaxPerForward = &configuration.MaxPendingAssociationsPerProxy
		fields.Rate.MaxPerForward = &configuration.MaxNewAssociationsPerSecondPerProxy
	} else {
		fields.Associations.Counts.MaxPerProxy = &configuration.MaxAssociationsPerProxy
		fields.Pending.MaxPerProxy = &configuration.MaxPendingAssociationsPerProxy
		fields.Rate.MaxPerProxy = &configuration.MaxNewAssociationsPerSecondPerProxy
	}
	return fields
}
