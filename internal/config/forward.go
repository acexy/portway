package config

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"

	"github.com/acexy/portway/internal/protocol"
)

// ValidForwardTargetIP ensures the authorized address family matches the
// actual dial and excludes wildcard, multicast and limited broadcast targets.
func ValidForwardTargetIP(ip string) bool {
	address, err := netip.ParseAddr(ip)
	return err == nil && address.String() == ip && validForwardTargetAddress(address)
}

func validForwardTargetAddress(address netip.Addr) bool {
	return !address.Is4In6() && address.Zone() == "" &&
		(address.IsGlobalUnicast() || address.IsLoopback() || address.IsLinkLocalUnicast())
}

func validateForwards(forwards []ForwardConfig, field string) error {
	if len(forwards) > hardMaxBindingsPerClient {
		return fmt.Errorf("%s must contain at most %d entries", field, hardMaxBindingsPerClient)
	}
	names := make(map[string]struct{}, len(forwards))
	listeners := make(map[string]struct{}, len(forwards))
	for index, forward := range forwards {
		if err := ValidateResourceName(forward.Name); err != nil {
			return fmt.Errorf("%s[%d].name has an invalid format", field, index)
		}
		if _, duplicate := names[forward.Name]; duplicate {
			return fmt.Errorf("%s[%d].name is duplicated", field, index)
		}
		names[forward.Name] = struct{}{}
		switch forward.Type {
		case protocol.ForwardTypeTCP, protocol.ForwardTypeUDP:
		default:
			return fmt.Errorf("%s[%d].type must be tcp or udp", field, index)
		}
		listenAddress, err := netip.ParseAddr(forward.Listen.IP)
		if err != nil || listenAddress.String() != forward.Listen.IP {
			return fmt.Errorf("%s[%d].listen.ip must be a canonical IP address", field, index)
		}
		if forward.Listen.Port == 0 {
			return fmt.Errorf("%s[%d].listen.port must be between 1 and 65535", field, index)
		}
		if !ValidForwardTargetIP(forward.Target.IP) {
			return fmt.Errorf("%s[%d].target.ip must be a canonical unicast IP address", field, index)
		}
		if forward.Target.Port == 0 {
			return fmt.Errorf("%s[%d].target.port must be between 1 and 65535", field, index)
		}
		listener := fmt.Sprintf("%s/%s/%d", forward.Type, listenAddress, forward.Listen.Port)
		if _, duplicate := listeners[listener]; duplicate {
			return fmt.Errorf("%s[%d] duplicates a %s listener", field, index, forward.Type)
		}
		listeners[listener] = struct{}{}
	}
	return nil
}

func validateProxyForwardNames(proxies []ProxyConfig, forwards []ForwardConfig) error {
	names := make(map[string]struct{}, len(proxies))
	for _, proxy := range proxies {
		names[proxy.Name] = struct{}{}
	}
	for index, forward := range forwards {
		if _, duplicate := names[forward.Name]; duplicate {
			return fmt.Errorf("forwards[%d].name duplicates a proxy name", index)
		}
	}
	return nil
}

func validateForwardServerConfig(configuration ForwardServerConfig) error {
	if configuration.Enabled && len(configuration.Rules) == 0 {
		return errors.New("forwards.rules must not be empty when forwards.enabled is true")
	}
	if err := validateForwardRules("forwards.rules", configuration.Rules); err != nil {
		return err
	}
	return validateUDPLimits("forwards.udp", EffectiveForwardUDPConfig(configuration), "max_per_forward")
}

func validateForwardRules(field string, rules []ForwardIPRule) error {
	prefixes := make([]indexedRule, len(rules))
	for index, rule := range rules {
		prefix, err := netip.ParsePrefix(rule.CIDR)
		if err != nil || prefix.String() != rule.CIDR || prefix != prefix.Masked() {
			return fmt.Errorf("%s[%d].cidr must be a canonical CIDR", field, index)
		}
		// Only reject entire unusable ranges. Broader rules can still contain
		// unicast addresses, so Match also validates the concrete destination.
		address := prefix.Addr()
		multicastOnly := address.IsMulticast() && (address.Is6() || prefix.Bits() >= 4)
		if address.Is4In6() || multicastOnly || (prefix.IsSingleIP() && !validForwardTargetAddress(address)) {
			return fmt.Errorf("%s[%d].cidr must contain a unicast target", field, index)
		}
		if rule.TCP != nil && len(rule.TCP) == 0 {
			return fmt.Errorf("%s[%d].tcp must not be empty", field, index)
		}
		if rule.UDP != nil && len(rule.UDP) == 0 {
			return fmt.Errorf("%s[%d].udp must not be empty", field, index)
		}
		if len(rule.TCP) == 0 && len(rule.UDP) == 0 {
			return fmt.Errorf("%s[%d] must contain tcp or udp port ranges", field, index)
		}
		if err := validateSortedPortRanges(
			fmt.Sprintf("%s[%d].tcp", field, index),
			rule.TCP,
		); err != nil {
			return err
		}
		if err := validateSortedPortRanges(
			fmt.Sprintf("%s[%d].udp", field, index),
			rule.UDP,
		); err != nil {
			return err
		}
		prefixes[index] = indexedRule{prefix: prefix, index: index}
	}
	sortPrefixes(prefixes)
	for i := 1; i < len(prefixes); i++ {
		if prefixes[i-1].prefix.Overlaps(prefixes[i].prefix) {
			return fmt.Errorf("%s[%d].cidr overlaps %s[%d].cidr", field, prefixes[i].index, field, prefixes[i-1].index)
		}
	}
	return nil
}

func validateSortedPortRanges(field string, ranges []PortRange) error {
	var previousEnd uint16
	for index, portRange := range ranges {
		if portRange.Start == 0 || portRange.End == 0 || portRange.Start > portRange.End {
			return fmt.Errorf("%s[%d] is invalid", field, index)
		}
		if index > 0 && portRange.Start <= previousEnd {
			return fmt.Errorf("%s must be sorted and non-overlapping", field)
		}
		previousEnd = portRange.End
	}
	return nil
}

type indexedRule struct {
	prefix netip.Prefix
	index  int
}

func sortPrefixes(entries []indexedRule) {
	slices.SortFunc(entries, func(a, b indexedRule) int {
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
}

// ForwardRuleIndex borrows validated, immutable rules for one configuration.
// Non-overlap means only the predecessor of the target address can match.
type ForwardRuleIndex struct {
	rules   []ForwardIPRule
	entries []indexedRule
}

func IndexForwardRules(rules []ForwardIPRule) ForwardRuleIndex {
	entries := make([]indexedRule, len(rules))
	for i, rule := range rules {
		prefix, err := netip.ParsePrefix(rule.CIDR)
		if err != nil {
			return ForwardRuleIndex{}
		}
		entries[i] = indexedRule{prefix: prefix, index: i}
	}
	sortPrefixes(entries)
	return ForwardRuleIndex{rules: rules, entries: entries}
}

func (index ForwardRuleIndex) lookup(address netip.Addr) (indexedRule, bool) {
	i := sort.Search(len(index.entries), func(i int) bool {
		return index.entries[i].prefix.Addr().Compare(address) > 0
	})
	if i == 0 || !index.entries[i-1].prefix.Contains(address) {
		return indexedRule{}, false
	}
	return index.entries[i-1], true
}

// ForwardRuleMatch identifies only the rule actually used by a binding.
// Changes to unrelated ports or protocols must not interrupt this binding.
type ForwardRuleMatch struct {
	CIDR  string
	Ports PortRange
}

func (index ForwardRuleIndex) Match(kind protocol.ForwardType, ip string, port uint16) (ForwardRuleMatch, bool) {
	address, err := netip.ParseAddr(ip)
	if err != nil || !validForwardTargetAddress(address) || port == 0 {
		return ForwardRuleMatch{}, false
	}
	entry, ok := index.lookup(address)
	if !ok {
		return ForwardRuleMatch{}, false
	}
	rule := index.rules[entry.index]
	var ranges []PortRange
	switch kind {
	case protocol.ForwardTypeTCP:
		ranges = rule.TCP
	case protocol.ForwardTypeUDP:
		ranges = rule.UDP
	default:
		return ForwardRuleMatch{}, false
	}
	ports, allowed := portRangeContaining(ranges, port)
	if !allowed {
		return ForwardRuleMatch{}, false
	}
	return ForwardRuleMatch{CIDR: rule.CIDR, Ports: ports}, true
}

// ValidateForwardConfiguration validates cross-file Forward safety boundaries.
func ValidateForwardConfiguration(configuration ServerConfig) error {
	if err := validateForwardServerConfig(configuration.Forwards); err != nil {
		return err
	}
	return validateForwardConfiguration(configuration)
}

func validateForwardConfiguration(configuration ServerConfig) error {
	global := IndexForwardRules(configuration.Forwards.Rules)
	for clientID, client := range configuration.GovernedClients {
		if err := validateForwardRuleSubset(
			"permissions.forwards.rules", global,
			client.Permissions.Forwards.Rules,
		); err != nil {
			return fmt.Errorf("governed client %q: %w", clientID, err)
		}
	}
	for clientID, client := range configuration.ManagedClients {
		if err := validateForwardRuleSubset(
			"restrictions.forwards.rules", global,
			client.Restrictions.Forwards.Rules,
		); err != nil {
			return fmt.Errorf("managed client %q: %w", clientID, err)
		}
		effectiveRules := global
		if len(client.Restrictions.Forwards.Rules) != 0 {
			effectiveRules = IndexForwardRules(client.Restrictions.Forwards.Rules)
		}
		for index, forward := range client.Configuration.Forwards {
			if _, allowed := effectiveRules.Match(
				forward.Type,
				forward.Target.IP,
				forward.Target.Port,
			); !allowed {
				return fmt.Errorf(
					"managed client %q configuration.forwards[%d] target is not allowed",
					clientID,
					index,
				)
			}
		}
	}
	return nil
}

func validateForwardRuleSubset(field string, global ForwardRuleIndex, child []ForwardIPRule) error {
	for childIndex, childRule := range child {
		childPrefix, err := netip.ParsePrefix(childRule.CIDR)
		entry, ok := global.lookup(childPrefix.Addr())
		if err != nil || !ok || entry.prefix.Bits() > childPrefix.Bits() ||
			!portRangesAreSubset(childRule.TCP, global.rules[entry.index].TCP) ||
			!portRangesAreSubset(childRule.UDP, global.rules[entry.index].UDP) {
			return fmt.Errorf(
				"%s[%d] is not a subset of server forwards.rules", field,
				childIndex,
			)
		}
	}
	return nil
}

func portRangesAreSubset(child []PortRange, parent []PortRange) bool {
	for _, interval := range child {
		containing, ok := portRangeContaining(parent, interval.End)
		if !ok || containing.Start > interval.Start {
			return false
		}
	}
	return true
}
