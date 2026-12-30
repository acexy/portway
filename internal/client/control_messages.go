package client

import (
	"context"
	"fmt"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func (session *controlSession) dispatch(ctx context.Context, envelope protocol.Envelope) error {
	switch envelope.Type {
	case protocol.MessageOpenLink:
		var request protocol.OpenLink
		if err := protocol.DecodePayload(envelope, &request); err != nil {
			return classifyControlProtocolError(err)
		}
		if protocol.ValidateControlID(request.LinkID) != nil || protocol.ValidateControlID(request.BindingID) != nil ||
			config.ValidateResourceName(request.ProxyName) != nil || !authentication.ValidTicket(request.Ticket) ||
			request.ExpiresAtUnixMS <= 0 ||
			!request.ProxyType.Negotiated(session.hello.Capabilities) {
			return fmt.Errorf("%w: invalid or unnegotiated Proxy link", transport.ErrProtocol)
		}
		request.ExpiresAtUnixMS = session.localExpiry(request.ExpiresAtUnixMS, 10*time.Second)
		session.links.open(request)
		session.logger.WithField("link_id", request.LinkID).Trace(
			"open link received",
		)
	case protocol.MessageCancelLink:
		var cancellation protocol.CancelLink
		if err := protocol.DecodePayload(envelope, &cancellation); err != nil {
			return classifyControlProtocolError(err)
		}
		if protocol.ValidateControlID(cancellation.LinkID) != nil {
			return fmt.Errorf("%w: invalid Proxy cancellation link ID", transport.ErrProtocol)
		}
		session.links.cancelLink(cancellation.LinkID)
	case protocol.MessageForwardLinkOffer, protocol.MessageForwardBindingRevoked,
		protocol.MessageForwardBindingActivated, protocol.MessageCancelForwardLink:
		return session.handleForward(envelope)
	case protocol.MessageVNetAssignment, protocol.MessageVNetActivate, protocol.MessageOpenVNetChannel,
		protocol.MessageVNetDeactivate, protocol.MessageVNetPeerOffer, protocol.MessageVNetPeerActivate, protocol.MessageVNetPeerRevoke:
		return session.handleVNet(envelope)
	case protocol.MessageManagedConfigCommitted:
		if session.commitTimeout == nil || session.forwards == nil || session.pending != nil {
			return fmt.Errorf("%w: unexpected managed configuration commit", transport.ErrProtocol)
		}
		session.commitTimeout = nil
		return session.commitManaged(envelope)
	case protocol.MessageManagedConfigPrepare, protocol.MessageManagedConfigActivate:
		if envelope.Type == protocol.MessageManagedConfigPrepare && session.commitTimeout != nil {
			return fmt.Errorf("%w: managed preparation before commit", transport.ErrProtocol)
		}
		activating := envelope.Type == protocol.MessageManagedConfigActivate && session.pending != nil
		if err := session.handleManaged(ctx, envelope); err != nil {
			return err
		}
		// A duplicate activation is acknowledged without extending the deadline.
		if activating {
			session.commitTimeout = time.After(controlHelloTimeout)
		}
	default:
		return fmt.Errorf("%w: unsupported control message %q", transport.ErrProtocol, envelope.Type)
	}
	return nil
}

func (session *controlSession) handleForward(envelope protocol.Envelope) error {
	if session.forwards == nil {
		return fmt.Errorf("%w: unexpected Forward message %s", transport.ErrProtocol, envelope.Type)
	}
	switch envelope.Type {
	case protocol.MessageForwardLinkOffer:
		var offer protocol.ForwardLinkOffer
		if err := protocol.DecodePayload(envelope, &offer); err != nil {
			return classifyControlProtocolError(err)
		}
		if protocol.ValidateControlID(offer.RequestID) != nil || protocol.ValidateControlID(offer.BindingID) != nil ||
			config.ValidateResourceName(offer.Name) != nil || !offer.Type.Negotiated(session.hello.Capabilities) {
			return fmt.Errorf("%w: invalid or unnegotiated Forward offer", transport.ErrProtocol)
		}
		if offer.Error != nil {
			if offer.LinkID != "" || offer.Ticket != "" || offer.ExpiresAtUnixMS != 0 ||
				!protocol.ValidErrorDetail(string(offer.Error.Code), offer.Error.Message) {
				return fmt.Errorf("%w: invalid Forward offer rejection", transport.ErrProtocol)
			}
		} else {
			if protocol.ValidateControlID(offer.LinkID) != nil || !authentication.ValidTicket(offer.Ticket) || offer.ExpiresAtUnixMS <= 0 {
				return fmt.Errorf("%w: invalid Forward link credentials", transport.ErrProtocol)
			}
			offer.ExpiresAtUnixMS = session.localExpiry(offer.ExpiresAtUnixMS, forwardLinkOfferTimeout)
		}
		session.forwards.deliverOffer(offer)
	case protocol.MessageForwardBindingRevoked:
		var revocation protocol.ForwardBindingRevoked
		if err := protocol.DecodePayload(envelope, &revocation); err != nil {
			return classifyControlProtocolError(err)
		}
		if protocol.ValidateControlID(revocation.BindingID) != nil || config.ValidateResourceName(revocation.Name) != nil ||
			revocation.Reason != protocol.ForwardPolicyChanged {
			return fmt.Errorf("%w: invalid Forward revocation", transport.ErrProtocol)
		}
		if !revocation.Type.Negotiated(session.hello.Capabilities) {
			return fmt.Errorf("%w: unnegotiated Forward revocation", transport.ErrProtocol)
		}
		session.forwards.revoke(revocation)
	case protocol.MessageForwardBindingActivated:
		var activation protocol.ForwardBindingActivated
		if err := protocol.DecodePayload(envelope, &activation); err != nil {
			return classifyControlProtocolError(err)
		}
		if !activation.Type.Negotiated(session.hello.Capabilities) {
			return fmt.Errorf("%w: unnegotiated Forward activation", transport.ErrProtocol)
		}
		if err := session.forwards.activate(activation); err != nil {
			return fmt.Errorf("activate Forward: %w", err)
		}
	case protocol.MessageCancelForwardLink:
		var cancellation protocol.CancelForwardLink
		if err := protocol.DecodePayload(envelope, &cancellation); err != nil {
			return classifyControlProtocolError(err)
		}
		if !protocol.SupportsForward(session.hello.Capabilities) || protocol.ValidateControlID(cancellation.LinkID) != nil {
			return fmt.Errorf("%w: invalid Forward cancellation", transport.ErrProtocol)
		}
		session.forwards.cancelLink(cancellation.LinkID)
	}
	return nil
}

func handlePayload[T any](envelope protocol.Envelope, handle func(T) error) error {
	var payload T
	if err := protocol.DecodePayload(envelope, &payload); err != nil {
		return classifyControlProtocolError(err)
	}
	return handle(payload)
}

func (session *controlSession) handleVNet(envelope protocol.Envelope) error {
	manager := session.vnet
	if manager == nil {
		return fmt.Errorf("%w: unexpected VNet message %s", transport.ErrProtocol, envelope.Type)
	}
	switch envelope.Type {
	case protocol.MessageVNetAssignment:
		return handlePayload(envelope, func(assignment protocol.VNetAssignment) error {
			if assignment.NetworkMode == protocol.VNetNetworkModeLoopback &&
				!coll.SliceContains(session.hello.Capabilities, protocol.CapabilityVNetLoopback) {
				return fmt.Errorf("%w: unnegotiated VNet loopback", transport.ErrProtocol)
			}
			if assignment.PeerRegistrationTicket != "" && (!session.peerNegotiated ||
				assignment.State != protocol.VNetStateEnabled || !authentication.ValidTicket(assignment.PeerRegistrationTicket)) {
				return fmt.Errorf("%w: invalid VNet peer registration", transport.ErrProtocol)
			}
			return manager.applyAssignment(assignment)
		})
	case protocol.MessageVNetActivate:
		return handlePayload(envelope, manager.activate)
	case protocol.MessageOpenVNetChannel:
		return handlePayload(envelope, func(offer protocol.OpenVNetChannel) error {
			if !authentication.ValidTicket(offer.Ticket) || offer.ExpiresAtUnixMS <= 0 {
				return fmt.Errorf("%w: invalid VNet channel credentials", transport.ErrProtocol)
			}
			offer.ExpiresAtUnixMS = session.localExpiry(offer.ExpiresAtUnixMS, 10*time.Second)
			return manager.offer(offer)
		})
	case protocol.MessageVNetDeactivate:
		return handlePayload(envelope, manager.deactivate)
	}
	if !session.peerNegotiated {
		return fmt.Errorf("%w: unexpected VNet peer message %s", transport.ErrProtocol, envelope.Type)
	}
	validPeer := func(generation uint64, id string) bool {
		return generation != 0 && id != session.hello.ClientID && config.ValidateClientID(id) == nil
	}
	switch envelope.Type {
	case protocol.MessageVNetPeerOffer:
		return handlePayload(envelope, func(offer protocol.VNetPeerOffer) error {
			if !validPeer(offer.PeerGeneration, offer.PeerClientID) {
				return fmt.Errorf("%w: invalid VNet peer identity", transport.ErrProtocol)
			}
			offer.ExpiresAtUnixMS = session.localExpiry(offer.ExpiresAtUnixMS, 15*time.Second)
			return manager.peerOffer(offer)
		})
	case protocol.MessageVNetPeerActivate:
		return handlePayload(envelope, func(activation protocol.VNetPeerActivate) error {
			if !validPeer(activation.PeerGeneration, activation.PeerClientID) {
				return fmt.Errorf("%w: invalid VNet peer activation", transport.ErrProtocol)
			}
			return manager.peerActivate(activation)
		})
	case protocol.MessageVNetPeerRevoke:
		return handlePayload(envelope, func(message protocol.VNetPeerRevoke) error {
			if !validPeer(message.PeerGeneration, message.PeerClientID) || !protocol.ValidErrorDetail(message.Reason, "") {
				return fmt.Errorf("%w: invalid VNet peer revocation", transport.ErrProtocol)
			}
			manager.peerRevoke(message)
			return nil
		})
	default:
		return fmt.Errorf("%w: unsupported VNet message %s", transport.ErrProtocol, envelope.Type)
	}
}
