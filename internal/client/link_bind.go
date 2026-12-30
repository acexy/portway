package client

import (
	"time"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

// Both directions use the same handshake. Only unambiguous acceptance transfers
// the stream to the data plane without the setup deadline.
func bindStream(stream transport.Stream, binding protocol.BindLink) protocol.LinkErrorCode {
	if binding.LinkID == "" || binding.BindingID == "" || binding.Ticket == "" {
		return protocol.LinkErrorInvalidBinding
	}
	if err := stream.SetDeadline(time.Now().Add(dataBindTimeout)); err != nil {
		return protocol.LinkErrorTransportFailed
	}
	if err := protocol.WriteControl(stream, protocol.MessageBindLink, binding); err != nil {
		return protocol.LinkErrorTransportFailed
	}
	envelope, err := protocol.ReadControl(stream)
	if err != nil {
		return protocol.LinkErrorTransportFailed
	}
	var result protocol.BindResult
	if envelope.Type != protocol.MessageBindResult || protocol.DecodePayload(envelope, &result) != nil ||
		result.LinkID != binding.LinkID {
		return protocol.LinkErrorInvalidBinding
	}
	if result.Status == protocol.LinkStatusRejected && result.Error != nil && result.Error.Valid() {
		return *result.Error
	}
	if result.Status != protocol.LinkStatusAccepted || result.Error != nil {
		return protocol.LinkErrorInvalidBinding
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return protocol.LinkErrorTransportFailed
	}
	return ""
}
