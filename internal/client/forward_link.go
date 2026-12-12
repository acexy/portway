package client

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/acexy/portway/internal/control"
	forwardtcp "github.com/acexy/portway/internal/forward/tcp"
	forwardudp "github.com/acexy/portway/internal/forward/udp"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

const forwardLinkOfferTimeout = 10 * time.Second

type forwardOfferRequest struct {
	context   context.Context
	runtime   *forwardRuntime
	ready     chan protocol.ForwardLinkOffer
	link      *forwardLink
	delivered bool
}

type forwardLink struct {
	context context.Context
	cancel  context.CancelFunc
	offer   protocol.ForwardLinkOffer
}

func (manager *forwardManager) serveUDPAssociation(
	runtime *forwardRuntime,
	association *forwardudp.Association,
) {
	link, err := manager.requestForwardOffer(association.Context, runtime)
	if err != nil {
		return
	}
	manager.serveForwardStream(link, func(ctx context.Context, stream transport.Stream) {
		association.Activate()
		_ = forwardudp.ForwardClient(
			ctx, stream, association.Packets, association.ReleaseQueue,
			association.Write, runtime.udpConfig.MaxDatagramSize, runtime.udpConfig.LinkWriteTimeout,
		)
	})
}

func (manager *forwardManager) serveTCP(runtime *forwardRuntime, visitor net.Conn, lease *forwardLease) {
	defer visitor.Close()
	stopVisitor := context.AfterFunc(runtime.context, func() { visitor.Close() })
	defer stopVisitor()
	link, err := manager.requestForwardOffer(runtime.context, runtime)
	if err != nil {
		return
	}
	stopLinkVisitor := context.AfterFunc(link.context, func() { visitor.Close() })
	defer stopLinkVisitor()
	manager.serveForwardStream(link, func(linkContext context.Context, stream transport.Stream) {
		lease.activate()
		_ = forwardtcp.Forward(linkContext, visitor, stream)
	})
}

func (manager *forwardManager) requestForwardOffer(
	ctx context.Context,
	runtime *forwardRuntime,
) (*forwardLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	requestID, err := control.NewID()
	if err != nil {
		return nil, err
	}
	offers := make(chan protocol.ForwardLinkOffer, 1)
	request := &forwardOfferRequest{context: ctx, runtime: runtime, ready: offers}
	manager.mutex.Lock()
	if len(manager.offers) >= maxForwardPending || manager.context.Err() != nil {
		manager.mutex.Unlock()
		return nil, errors.New("Forward offer capacity reached or manager closed")
	}
	manager.offers[requestID] = request
	manager.mutex.Unlock()
	accepted := false
	defer func() {
		manager.mutex.Lock()
		delete(manager.offers, requestID)
		link := request.link
		manager.mutex.Unlock()
		if !accepted && link != nil {
			manager.releaseForwardLink(link)
			manager.cancelForwardOffer(link.offer.LinkID)
		}
	}()
	if err := manager.writer.Write(protocol.MessageRequestForwardLink, protocol.RequestForwardLink{
		RequestID: requestID,
		Name:      runtime.configuration.Name,
		Type:      runtime.configuration.Type,
		BindingID: runtime.bindingID,
	}); err != nil {
		return nil, err
	}
	timer := time.NewTimer(forwardLinkOfferTimeout)
	defer timer.Stop()
	var offer protocol.ForwardLinkOffer
	select {
	case offer = <-offers:
	case <-timer.C:
		return nil, errors.New("Forward Link offer timed out")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if offer.Error != nil || request.link == nil {
		code := string(protocol.LinkErrorInvalidBinding)
		if offer.Error != nil {
			code = string(offer.Error.Code)
		}
		manager.logger.DebugWithFields("Forward Link offer rejected", map[string]any{
			"event": "forward_link_rejected", "forward_name": runtime.configuration.Name,
			"forward_type": runtime.configuration.Type, "error_code": code,
		})
		return nil, errors.New("Forward Link offer was rejected")
	}
	accepted = true
	return request.link, nil
}

func (manager *forwardManager) serveForwardStream(
	link *forwardLink,
	handler func(context.Context, transport.Stream),
) {
	defer manager.releaseForwardLink(link)
	offer := link.offer
	// Stop expiry after Bind; active streams retain their normal lifetime.
	timer := time.AfterFunc(time.Until(time.UnixMilli(offer.ExpiresAtUnixMS)), link.cancel)
	defer timer.Stop()
	if link.context.Err() != nil {
		manager.cancelForwardOffer(offer.LinkID)
		return
	}
	stream, err := manager.transport.OpenDataStream(link.context)
	if err != nil {
		manager.reportForwardFailure(offer.LinkID, protocol.LinkErrorTransportFailed)
		return
	}
	defer stream.Close()
	stopStream := context.AfterFunc(link.context, func() { stream.Close() })
	defer stopStream()
	if failure := manager.bindForwardStream(stream, offer); failure != "" {
		manager.reportForwardFailure(offer.LinkID, failure)
		return
	}
	if !timer.Stop() || link.context.Err() != nil {
		manager.cancelForwardOffer(offer.LinkID)
		return
	}
	handler(link.context, stream)
}

func (manager *forwardManager) releaseForwardLink(link *forwardLink) {
	link.cancel()
	manager.mutex.Lock()
	if manager.links[link.offer.LinkID] == link {
		delete(manager.links, link.offer.LinkID)
	}
	manager.mutex.Unlock()
}

func (manager *forwardManager) cancelForwardOffer(linkID string) {
	_ = manager.writer.Write(protocol.MessageCancelForwardLink, protocol.CancelForwardLink{LinkID: linkID})
}

func (manager *forwardManager) bindForwardStream(
	stream transport.Stream,
	offer protocol.ForwardLinkOffer,
) protocol.LinkErrorCode {
	if err := stream.SetDeadline(time.Now().Add(dataBindTimeout)); err != nil {
		return protocol.LinkErrorTransportFailed
	}
	if err := protocol.WriteControl(stream, protocol.MessageBindLink, protocol.BindLink{
		ClientID:  manager.clientID,
		SessionID: manager.sessionID,
		LinkID:    offer.LinkID,
		ProxyType: protocol.ProxyType(offer.Type),
		BindingID: offer.BindingID,
		Ticket:    offer.Ticket,
		Direction: protocol.LinkDirectionForward,
	}); err != nil {
		return protocol.LinkErrorTransportFailed
	}
	envelope, err := protocol.ReadControl(stream)
	if err != nil || envelope.Type != protocol.MessageBindResult {
		return protocol.LinkErrorTransportFailed
	}
	return completeLinkBinding(stream, envelope, offer.LinkID)
}

func (manager *forwardManager) deliverOffer(offer protocol.ForwardLinkOffer) {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	request := manager.offers[offer.RequestID]
	if request != nil && !request.delivered {
		request.delivered = true
		if offer.Error == nil && offer.LinkID != "" && offer.Ticket != "" &&
			offer.BindingID == request.runtime.bindingID && offer.Type == request.runtime.configuration.Type &&
			offer.Name == request.runtime.configuration.Name && offer.ExpiresAtUnixMS > time.Now().UnixMilli() {
			if _, exists := manager.links[offer.LinkID]; exists {
				return
			}
			ctx, cancel := context.WithCancel(request.context)
			request.link = &forwardLink{context: ctx, cancel: cancel, offer: offer}
			manager.links[offer.LinkID] = request.link
		}
		select {
		case request.ready <- offer:
		default:
		}
	}
}

func (manager *forwardManager) cancelLink(linkID string) {
	manager.mutex.Lock()
	link := manager.links[linkID]
	manager.mutex.Unlock()
	if link != nil {
		link.cancel()
	}
}

func (manager *forwardManager) reportForwardFailure(linkID string, code protocol.LinkErrorCode) {
	manager.mutex.Lock()
	current := manager.links[linkID]
	manager.mutex.Unlock()
	fields := map[string]any{"event": "forward_link_failed", "error_code": code}
	if current != nil {
		fields["forward_name"], fields["forward_type"] = current.offer.Name, current.offer.Type
	}
	manager.logger.DebugWithFields("Forward Link establishment failed", fields)
	_ = manager.writer.Write(protocol.MessageForwardLinkFailed, protocol.ForwardLinkFailed{
		LinkID: linkID,
		Code:   code,
	})
}
