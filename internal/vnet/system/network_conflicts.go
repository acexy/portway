package system

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// networkEntry retains the interface evidence from the snapshot used for admission.
type networkEntry struct {
	netip.Prefix
	interfaceName  string
	interfaceIndex int
	interfaceIP    netip.Addr
	routeTable     string
	routeProtocol  string
	routeFlags     int
}

type networkConflict struct {
	candidate          netip.Prefix
	entry              networkEntry
	isRoute            bool
	networkAgent       string
	adapterDescription string
}

func (conflict *networkConflict) Unwrap() error { return ErrForeignResource }

func (conflict *networkConflict) Error() string {
	entry := conflict.entry
	kind := "interface_address"
	if conflict.isRoute {
		kind = "route"
	}
	var message strings.Builder
	fmt.Fprintf(&message, "%s: VNet CIDR %s conflict_kind=%s conflict_prefix=%s", ErrForeignResource, conflict.candidate, kind, entry.Prefix)
	if entry.interfaceName != "" {
		fmt.Fprintf(&message, " interface_name=%q", entry.interfaceName)
	}
	if entry.interfaceIndex > 0 {
		fmt.Fprintf(&message, " interface_index=%d", entry.interfaceIndex)
	}
	if entry.interfaceIP.IsValid() {
		fmt.Fprintf(&message, " interface_ip=%s", entry.interfaceIP)
	}
	if entry.routeTable != "" {
		fmt.Fprintf(&message, " route_table=%q", entry.routeTable)
	}
	if entry.routeProtocol != "" {
		fmt.Fprintf(&message, " route_protocol=%q", entry.routeProtocol)
	}
	if entry.routeFlags != 0 {
		fmt.Fprintf(&message, " route_flags=%#x", entry.routeFlags)
	}
	if conflict.networkAgent != "" {
		fmt.Fprintf(&message, " network_agent=%q", conflict.networkAgent)
	}
	if conflict.adapterDescription != "" {
		fmt.Fprintf(&message, " adapter_description=%q", conflict.adapterDescription)
	}
	switch strings.ToLower(entry.interfaceName) {
	case "docker0":
		message.WriteString(" application_hint=Docker hint_source=interface_name")
	case "tailscale0", "tailscale":
		message.WriteString(" application_hint=Tailscale hint_source=interface_name")
	case "podman0":
		message.WriteString(" application_hint=Podman hint_source=interface_name")
	}
	return message.String()
}

func checkNetworkConflicts(spec NetworkSpec, routes []networkEntry) error {
	return checkNetworkConflictsExcluding(spec, routes, "")
}

func checkNetworkConflictsExcluding(spec NetworkSpec, routes []networkEntry, ownedInterface string) error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("inspect VNet address conflicts: %w", err)
	}
	var addresses []networkEntry
	for _, device := range interfaces {
		if device.Name == ownedInterface {
			continue
		}
		values, err := device.Addrs()
		if err != nil {
			return fmt.Errorf("inspect VNet interface addresses: %w", err)
		}
		for _, value := range values {
			prefix, err := netip.ParsePrefix(value.String())
			if err != nil {
				return fmt.Errorf("inspect VNet interface address: %w", err)
			}
			if prefix.Addr().Is4() {
				addresses = append(addresses, networkEntry{Prefix: prefix, interfaceName: device.Name, interfaceIndex: device.Index})
			}
		}
	}
	return validateNetworkConflicts(netip.MustParsePrefix(spec.CIDR), addresses, routes, interfaces)
}

func validateNetworkConflicts(candidate netip.Prefix, addresses, routes []networkEntry, interfaces []net.Interface) error {
	for _, address := range addresses {
		if candidate.Overlaps(address.Prefix) {
			return &networkConflict{candidate: candidate, entry: address}
		}
	}
	for _, route := range routes {
		// Broader routes coexist through longest-prefix matching.
		if route.Bits() >= candidate.Bits() && candidate.Overlaps(route.Prefix) {
			if route.interfaceIP.IsValid() {
				for _, address := range addresses {
					if address.Addr() != route.interfaceIP {
						continue
					}
					if route.interfaceIndex != 0 && route.interfaceIndex != address.interfaceIndex {
						// Multiple adapters use this IP; only the address is reliable.
						route.interfaceIndex = 0
						break
					}
					route.interfaceIndex = address.interfaceIndex
				}
			}
			for _, device := range interfaces {
				if device.Index == route.interfaceIndex || device.Name == route.interfaceName {
					route.interfaceName, route.interfaceIndex = device.Name, device.Index
					break
				}
			}
			return &networkConflict{candidate: candidate, entry: route, isRoute: true}
		}
	}
	return nil
}
