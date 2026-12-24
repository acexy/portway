package protocol

import (
	"errors"
	"fmt"

	"github.com/acexy/golang-toolkit/util/coll"
)

// ProxyType identifies end-to-end proxy semantics carried through Portway.
type ProxyType string

const (
	// ProxyTypeTCP identifies a reliable TCP byte-stream proxy.
	ProxyTypeTCP ProxyType = "tcp"
	// ProxyTypeHTTP identifies an HTTP domain-routing proxy.
	ProxyTypeHTTP ProxyType = "http"
	// ProxyTypeUDP identifies a UDP datagram proxy.
	ProxyTypeUDP ProxyType = "udp"
)

func (kind ProxyType) Valid() bool {
	return kind == ProxyTypeTCP || kind == ProxyTypeUDP || kind == ProxyTypeHTTP
}

// Negotiated accepts only proxy capabilities, even if another negotiated
// capability has the same string as an untrusted proxy type.
func (kind ProxyType) Negotiated(capabilities []Capability) bool {
	return kind.Valid() && coll.SliceContains(capabilities, Capability(kind))
}

// HTTPPublicScheme identifies one public listener allowed for an HTTP proxy.
type HTTPPublicScheme string

const (
	// HTTPPublicSchemeHTTP allows plaintext requests from the public HTTP listener.
	HTTPPublicSchemeHTTP HTTPPublicScheme = "http"
	// HTTPPublicSchemeHTTPS allows TLS-terminated requests from the public HTTPS listener.
	HTTPPublicSchemeHTTPS HTTPPublicScheme = "https"
)

const maxHTTPPublicSchemes = 2

var ErrTooManyPublicSchemes = errors.New("too many HTTP public schemes")

// ValidateHTTPPublicSchemes checks explicit schemes. The caller supplies the default.
func ValidateHTTPPublicSchemes(schemes []HTTPPublicScheme) error {
	if len(schemes) > maxHTTPPublicSchemes {
		return ErrTooManyPublicSchemes
	}
	for index, scheme := range schemes {
		if scheme != HTTPPublicSchemeHTTP && scheme != HTTPPublicSchemeHTTPS {
			return fmt.Errorf("item %d must be http or https", index)
		}
		if index > 0 && scheme == schemes[0] {
			return fmt.Errorf("duplicate scheme %q", scheme)
		}
	}
	return nil
}

// ProxyStatus identifies the effective state of one declared proxy.
type ProxyStatus string

const (
	// ProxyStatusActive indicates that a new proxy listener is active.
	ProxyStatusActive ProxyStatus = "active"
	// ProxyStatusUnchanged indicates that an existing proxy listener was retained.
	ProxyStatusUnchanged ProxyStatus = "unchanged"
)

// ProxyDeclaration contains server-visible proxy configuration.
type ProxyDeclaration struct {
	Name          string             `json:"name"`
	Type          ProxyType          `json:"type"`
	RemotePort    uint16             `json:"remote_port,omitempty"`
	Domain        string             `json:"domain,omitempty"`
	PublicSchemes []HTTPPublicScheme `json:"public_schemes,omitempty"`
}

// AllowsPublicScheme reports whether an HTTP declaration permits one listener.
func (declaration ProxyDeclaration) AllowsPublicScheme(scheme HTTPPublicScheme) bool {
	if len(declaration.PublicSchemes) == 0 {
		return scheme == HTTPPublicSchemeHTTP
	}
	return coll.SliceContains(declaration.PublicSchemes, scheme)
}

// ProxyResult describes one successfully applied proxy.
type ProxyResult struct {
	Name       string      `json:"name"`
	Status     ProxyStatus `json:"status"`
	RemotePort uint16      `json:"remote_port"`
	Domain     string      `json:"domain,omitempty"`
}
