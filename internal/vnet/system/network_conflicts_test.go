package system

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestNetworkConflictBoundaries(t *testing.T) {
	candidate := netip.MustParsePrefix("172.20.0.0/16")
	for _, test := range []struct {
		name     string
		address  string
		route    string
		conflict bool
	}{
		{"default route", "192.168.1.2/24", "0.0.0.0/0", false},
		{"address overlap", "172.20.1.2/24", "0.0.0.0/0", true},
		{"containing address", "172.16.1.2/12", "128.0.0.0/1", true},
		{"VPN catch-all route", "198.18.0.1/30", "128.0.0.0/1", false},
		{"containing route", "192.168.1.2/24", "172.16.0.0/12", false},
		{"equal route", "192.168.1.2/24", "172.20.0.0/16", true},
		{"contained route", "192.168.1.2/24", "172.20.1.0/24", true},
		{"host route", "192.168.1.2/24", "172.20.1.2/32", true},
		{"adjacent route", "192.168.1.2/24", "172.21.0.0/16", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateNetworkConflicts(candidate,
				[]networkEntry{{Prefix: netip.MustParsePrefix(test.address)}},
				[]networkEntry{{Prefix: netip.MustParsePrefix(test.route)}}, nil)
			if errors.Is(err, ErrForeignResource) != test.conflict {
				t.Fatalf("conflict = %v, want %v", err, test.conflict)
			}
		})
	}
}

func TestRouteConflictMatchesInterfaceEvidence(t *testing.T) {
	candidate := netip.MustParsePrefix("172.20.0.0/16")
	address := networkEntry{Prefix: netip.MustParsePrefix("192.0.2.1/24"), interfaceIndex: 7, interfaceName: "docker0"}
	route := networkEntry{Prefix: netip.MustParsePrefix("172.20.0.2/32"), interfaceIP: address.Addr()}
	devices := []net.Interface{{Index: 7, Name: "docker0"}, {Index: 8, Name: "en1"}}
	err := validateNetworkConflicts(candidate, []networkEntry{address}, []networkEntry{route}, devices)
	for _, field := range []string{"conflict_kind=route", "conflict_prefix=172.20.0.2/32", "interface_index=7",
		"interface_name=\"docker0\"", "application_hint=Docker", "hint_source=interface_name"} {
		if !errors.Is(err, ErrForeignResource) || !strings.Contains(err.Error(), field) {
			t.Fatalf("missing %s in %v", field, err)
		}
	}
	second := address
	second.interfaceIndex = 8
	err = validateNetworkConflicts(candidate, []networkEntry{address, second}, []networkEntry{route}, devices)
	if !errors.Is(err, ErrForeignResource) || !strings.Contains(err.Error(), "interface_ip=192.0.2.1") ||
		strings.Contains(err.Error(), "interface_name") || strings.Contains(err.Error(), "application_hint") {
		t.Fatalf("ambiguous interface reported: %v", err)
	}
	err = validateNetworkConflicts(address.Prefix.Masked(), []networkEntry{address}, nil, devices)
	if !errors.Is(err, ErrForeignResource) || !strings.Contains(err.Error(), "conflict_kind=interface_address") ||
		!strings.Contains(err.Error(), "interface_index=7") {
		t.Fatalf("missing address interface: %v", err)
	}
}
