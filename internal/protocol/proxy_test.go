package protocol

import "testing"

func TestProxyAndForwardCapabilitiesAreDisjoint(t *testing.T) {
	capabilities := []Capability{CapabilityTCP, CapabilityHTTP, CapabilityUDPForward, CapabilityJSONControl, CapabilityVNetIPv4}
	if !ProxyTypeTCP.Negotiated(capabilities) || !ProxyTypeHTTP.Negotiated(capabilities) ||
		!ForwardTypeUDP.Negotiated(capabilities) || !SupportsForward(capabilities) {
		t.Fatal("negotiated type rejected")
	}
	if ProxyTypeUDP.Negotiated(capabilities) || ForwardTypeTCP.Negotiated(capabilities) ||
		ForwardType("unknown").Negotiated([]Capability{CapabilityTCPForward, CapabilityUDPForward}) {
		t.Fatal("unnegotiated type accepted")
	}
	for _, other := range []Capability{CapabilityUDPForward, CapabilityJSONControl, CapabilityVNetIPv4} {
		if ProxyType(other).Negotiated(capabilities) {
			t.Fatalf("non-proxy capability %q authorized a proxy", other)
		}
	}
}

func TestEmptyHTTPPublicSchemesDefaultToHTTP(t *testing.T) {
	declaration := ProxyDeclaration{Type: ProxyTypeHTTP}
	if !declaration.AllowsPublicScheme(HTTPPublicSchemeHTTP) {
		t.Fatal("empty public schemes did not allow the default HTTP listener")
	}
	if declaration.AllowsPublicScheme(HTTPPublicSchemeHTTPS) {
		t.Fatal("empty public schemes unexpectedly allowed HTTPS")
	}
}
