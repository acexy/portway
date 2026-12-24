package config

import (
	"fmt"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
)

const (
	maxProxyMirrorGroups  = 128
	MaxProxyMirrorMembers = 32
	maxProxyMirrorPorts   = 128
)

type mirrorPortOwner struct {
	name           string
	managedMembers map[string]struct{}
}

// ValidateProxyMirrorConfiguration validates endpoint ownership after authentication files load.
func ValidateProxyMirrorConfiguration(configuration ServerConfig) error {
	if len(configuration.Proxies.Mirror.Governed)+len(configuration.Proxies.Mirror.Managed) >
		maxProxyMirrorGroups {
		return fmt.Errorf("proxies.mirror may contain at most %d groups", maxProxyMirrorGroups)
	}
	names := make(map[string]struct{})
	ports := make(map[proxyPortKey]mirrorPortOwner)
	if err := validateProxyMirrorGroups(
		"proxies.mirror.governed",
		authentication.ModeGoverned,
		configuration.Proxies.Mirror.Governed,
		configuration,
		names,
		ports,
	); err != nil {
		return err
	}
	if err := validateProxyMirrorGroups(
		"proxies.mirror.managed",
		authentication.ModeManaged,
		configuration.Proxies.Mirror.Managed,
		configuration,
		names,
		ports,
	); err != nil {
		return err
	}
	return validateManagedClientConflicts(configuration.ManagedClients, ports)
}

func validateProxyMirrorGroups(
	path string,
	mode authentication.Mode,
	groups []ProxyMirrorGroupConfig,
	configuration ServerConfig,
	names map[string]struct{},
	ports map[proxyPortKey]mirrorPortOwner,
) error {
	for index, group := range groups {
		field := fmt.Sprintf("%s[%d]", path, index)
		if !resourceNamePattern.MatchString(group.Name) {
			return fmt.Errorf("%s.name is invalid", field)
		}
		if _, duplicate := names[group.Name]; duplicate {
			return fmt.Errorf("%s.name %q is duplicated", field, group.Name)
		}
		names[group.Name] = struct{}{}
		if group.Type != protocol.ProxyTypeTCP && group.Type != protocol.ProxyTypeUDP {
			return fmt.Errorf("%s.type must be tcp or udp", field)
		}
		if len(group.Public.PortRanges) == 0 {
			return fmt.Errorf("%s.public.port_ranges must not be empty", field)
		}
		if err := validateSortedPortRanges(field+".public.port_ranges", group.Public.PortRanges); err != nil {
			return err
		}
		// Enforce the global endpoint bound before expanding any ranges.
		remaining := maxProxyMirrorPorts - len(ports)
		for _, interval := range group.Public.PortRanges {
			remaining -= int(interval.End) - int(interval.Start) + 1
			if remaining < 0 {
				return fmt.Errorf("proxies.mirror may expand to at most %d public endpoints", maxProxyMirrorPorts)
			}
		}
		groupPorts := group.Public.Ports()
		if group.PrimaryClientID == "" {
			return fmt.Errorf("%s.primary_client_id is required", field)
		}
		if len(group.ClientIDs) == 0 || len(group.ClientIDs) > MaxProxyMirrorMembers {
			return fmt.Errorf("%s.client_ids must contain between 1 and %d entries", field, MaxProxyMirrorMembers)
		}
		members := make(map[string]struct{}, len(group.ClientIDs))
		for _, clientID := range group.ClientIDs {
			if err := ValidateClientID(clientID); err != nil {
				return fmt.Errorf("%s.client_ids: %w", field, err)
			}
			if _, duplicate := members[clientID]; duplicate {
				return fmt.Errorf("%s.client_ids contains duplicate ClientID %q", field, clientID)
			}
			members[clientID] = struct{}{}
			if err := validateProxyMirrorMember(mode, clientID, group, groupPorts, configuration); err != nil {
				return fmt.Errorf("%s: %w", field, err)
			}
		}
		if _, primaryMember := members[group.PrimaryClientID]; !primaryMember {
			return fmt.Errorf("%s.primary_client_id must be present in client_ids", field)
		}
		owner := mirrorPortOwner{name: group.Name}
		if mode == authentication.ModeManaged {
			owner.managedMembers = members
		}
		for _, port := range groupPorts {
			key := proxyPortKey{proxyType: group.Type, port: port}
			if previous, exists := ports[key]; exists {
				return fmt.Errorf("%s public endpoint conflicts with mirror group %q", field, previous.name)
			}
			ports[key] = owner
		}
	}
	return nil
}

func validateProxyMirrorMember(
	mode authentication.Mode,
	clientID string,
	group ProxyMirrorGroupConfig,
	ports []uint16,
	configuration ServerConfig,
) error {
	switch mode {
	case authentication.ModeGoverned:
		client, exists := configuration.GovernedClients[clientID]
		if !exists {
			return fmt.Errorf("governed client_id %q does not exist", clientID)
		}
		var permission *ProxyPermission
		if group.Type == protocol.ProxyTypeTCP {
			permission = client.Permissions.Proxies.TCP
		} else {
			permission = client.Permissions.Proxies.UDP
		}
		if permission == nil {
			return fmt.Errorf("client_id %q is not permitted to use the mirror ports", clientID)
		}
		for _, port := range ports {
			if !permission.AllowsPort(port) {
				return fmt.Errorf("client_id %q is not permitted to use mirror port %d", clientID, port)
			}
		}
	case authentication.ModeManaged:
		client, exists := configuration.ManagedClients[clientID]
		if !exists {
			return fmt.Errorf("managed client_id %q does not exist", clientID)
		}
		for _, port := range ports {
			matches := 0
			for _, proxy := range client.Configuration.Proxies {
				if proxy.Type == group.Type && proxy.Public.Port == port {
					matches++
				}
			}
			if matches != 1 {
				return fmt.Errorf("client_id %q must configure exactly one matching proxy for port %d", clientID, port)
			}
		}
	}
	return nil
}
