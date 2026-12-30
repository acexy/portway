package protocol

import (
	"encoding/json/jsontext"
	"errors"

	"github.com/acexy/portway/internal/limits"
)

// VNetMaximumPeerCandidates includes the server-reflexive endpoint.
const VNetMaximumPeerCandidates = 16

// VNetMaximumPeerPortRanges keeps both lists in an offer below 64 KiB combined.
const VNetMaximumPeerPortRanges = 1024

// Check only array elements with a wire limit. Leave other control messages
// on the standard decoding path, including high-frequency Ping and OpenLink.
func checkArrayLimit(decoder *jsontext.Decoder, maximum int64, overflow error) error {
	kind, count := decoder.StackIndex(decoder.StackDepth())
	if kind == jsontext.KindBeginArray && count >= maximum {
		return overflow
	}
	return errors.ErrUnsupported // Continue with the standard strict decoder.
}

func (*Capability) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, maxCapabilities, ErrInvalidControlMessage)
}

func (*HTTPPublicScheme) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, maxHTTPPublicSchemes, ErrTooManyPublicSchemes)
}

func (*ProxyDeclaration) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, limits.HardMaxBindingsPerClient, ErrTooManyProxies)
}

func (*ForwardDeclaration) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, limits.HardMaxBindingsPerClient, ErrTooManyForwards)
}

func (*ProxyResult) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, limits.HardMaxBindingsPerClient, ErrInvalidControlMessage)
}

func (*ForwardResult) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, limits.HardMaxBindingsPerClient, ErrInvalidControlMessage)
}

func (*ManagedProxy) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, limits.HardMaxBindingsPerClient, ErrInvalidControlMessage)
}

func (*ManagedForward) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, limits.HardMaxBindingsPerClient, ErrInvalidControlMessage)
}

func (*VNetPeerCandidate) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, VNetMaximumPeerCandidates, ErrInvalidControlMessage)
}

func (*VNetPeerPortRange) UnmarshalJSONFrom(decoder *jsontext.Decoder) error {
	return checkArrayLimit(decoder, VNetMaximumPeerPortRanges, ErrInvalidControlMessage)
}
