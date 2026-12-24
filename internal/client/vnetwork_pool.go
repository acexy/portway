package client

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
	"github.com/acexy/portway/internal/vnet"
)

func (manager *clientVNetManager) activate(activation protocol.VNetActivate) error {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.device == nil || manager.activated || manager.assignment.State != protocol.VNetStateEnabled ||
		activation.PoolGeneration != manager.assignment.PoolGeneration ||
		activation.ConfigGeneration != manager.assignment.ConfigGeneration {
		return fmt.Errorf("%w: invalid VNet activation", transport.ErrProtocol)
	}
	manager.activated = true
	manager.offers = make(map[uint8]protocol.OpenVNetChannel, manager.assignment.PacketChannels)
	return nil
}

func (manager *clientVNetManager) offer(offer protocol.OpenVNetChannel) error {
	manager.mutex.Lock()
	assignment := manager.assignment
	if assignment.State != protocol.VNetStateEnabled || manager.device == nil || !manager.activated {
		manager.mutex.Unlock()
		return nil
	}
	if offer.PoolGeneration != assignment.PoolGeneration ||
		offer.ChannelCount != assignment.PacketChannels ||
		offer.ChannelIndex >= offer.ChannelCount {
		manager.mutex.Unlock()
		return fmt.Errorf("%w: invalid VNet channel offer", transport.ErrProtocol)
	}
	if _, duplicate := manager.offers[offer.ChannelIndex]; duplicate || manager.offers == nil {
		manager.mutex.Unlock()
		return fmt.Errorf("%w: duplicate VNet channel offer", transport.ErrProtocol)
	}
	if offer.ExpiresAtUnixMS <= time.Now().UnixMilli() {
		manager.retryPoolLocked(assignment)
		manager.mutex.Unlock()
		return nil
	}
	manager.offers[offer.ChannelIndex] = offer
	if len(manager.offers) < int(assignment.PacketChannels) {
		manager.mutex.Unlock()
		return nil
	}
	// Transfer tickets to exactly one opener. The active pool retains no raw tickets.
	offers, sessionContext := manager.offers, manager.sessionContext
	manager.offers = nil
	manager.mutex.Unlock()
	manager.waitGroup.Go(func() { manager.openPool(sessionContext, assignment, offers) })
	return nil
}

// Retire the entire candidate, including offers still in flight. Reporting
// asynchronously keeps heartbeat and unrelated control dispatch responsive.
func (manager *clientVNetManager) retryPoolLocked(assignment protocol.VNetAssignment) {
	manager.activated = false
	manager.offers = nil
	manager.poolFailures++
	if manager.recoveryStarted.IsZero() {
		manager.recoveryStarted = time.Now()
	}
	parent := manager.sessionContext
	if parent == nil {
		parent = manager.context
	}
	if parent == nil || manager.writer == nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	manager.poolCancel = cancel
	manager.bindRetryDelay = min(max(2*manager.bindRetryDelay, 100*time.Millisecond), 5*time.Second)
	delay := manager.bindRetryDelay
	writer := manager.writer
	manager.waitGroup.Go(func() {
		defer cancel()
		if !waitForRetry(ctx, delay) {
			return
		}
		manager.mutex.Lock()
		current := ctx.Err() == nil && manager.writer == writer &&
			manager.assignment.PoolGeneration == assignment.PoolGeneration
		manager.mutex.Unlock()
		if current {
			_ = writer.Write(protocol.MessageVNetStatus, protocol.VNetStatus{
				State: protocol.VNetStateFailed, Code: "channel_bind_failed",
				PoolGeneration: assignment.PoolGeneration, ConfigGeneration: assignment.ConfigGeneration,
			})
		}
	})
}

func (manager *clientVNetManager) openPool(
	sessionContext context.Context,
	assignment protocol.VNetAssignment,
	offers map[uint8]protocol.OpenVNetChannel,
) {
	manager.mutex.Lock()
	if manager.assignment.PoolGeneration != assignment.PoolGeneration || !manager.activated ||
		sessionContext == nil || sessionContext.Err() != nil || manager.transport == nil {
		manager.mutex.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(sessionContext)
	manager.poolCancel = cancel
	transportSession := manager.transport
	clientID, sessionID := manager.clientID, manager.sessionID
	manager.mutex.Unlock()
	channels := make([]clientVNetChannel, int(assignment.PacketChannels))
	for index := range channels {
		offer := offers[uint8(index)]
		stream, err := bindVNetChannel(ctx, transportSession, protocol.BindVNetChannel{
			ClientID: clientID, SessionID: sessionID,
			TransportGeneration: assignment.TransportGeneration, VirtualIP: assignment.ClientIP,
			PoolGeneration: offer.PoolGeneration, ChannelIndex: offer.ChannelIndex,
			ChannelCount: offer.ChannelCount, Ticket: offer.Ticket,
		}, time.UnixMilli(offer.ExpiresAtUnixMS))
		if err != nil {
			closeVNetChannels(channels)
			manager.mutex.Lock()
			if ctx.Err() == nil && manager.activated && manager.assignment.PoolGeneration == assignment.PoolGeneration {
				manager.retryPoolLocked(assignment)
			}
			manager.mutex.Unlock()
			cancel()
			return
		}
		channels[index] = clientVNetChannel{
			stream: stream,
			writer: vnet.NewPacketWriter(ctx, stream, assignment.MTU, clientVNetChannelWriteTimeout),
		}
	}
	manager.mutex.Lock()
	if manager.assignment.PoolGeneration != assignment.PoolGeneration || ctx.Err() != nil || !manager.activated || manager.device == nil {
		manager.mutex.Unlock()
		cancel()
		closeVNetChannels(channels)
		return
	}
	manager.channels = channels
	manager.bindRetryDelay = 0
	if !manager.recoveryStarted.IsZero() {
		manager.lastRecovery = time.Since(manager.recoveryStarted)
		manager.recoveries++
		manager.recoveryStarted = time.Time{}
	}
	device := manager.device
	manager.mutex.Unlock()
	if err := manager.reportAssignmentStatus(ctx, assignment, protocol.VNetStateActive, ""); err != nil {
		manager.failPool(ctx, assignment.PoolGeneration, vnetFailureStatusReportFailed)
		return
	}
	manager.logger.InfoWithFields("VNet is active", map[string]any{
		"event":          "vnet_active",
		"interface_name": device.Name(),
		"virtual_ip":     assignment.ClientIP,
		"cidr":           assignment.CIDR,
		"channel_count":  len(channels),
	})
	for _, channel := range channels {
		manager.waitGroup.Go(func() { manager.readChannel(ctx, device, assignment, channel.stream) })
	}
}

// The ticket bounds stream admission as well as binding I/O. A successful
// channel outlives the ticket and is subsequently owned by the pool.
func bindVNetChannel(
	parent context.Context,
	session transport.ClientSession,
	binding protocol.BindVNetChannel,
	deadline time.Time,
) (transport.Stream, error) {
	ctx, cancel := context.WithDeadline(parent, deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream, err := session.OpenDataStream(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Close() })
	accepted := false
	defer func() {
		if !accepted && stop() {
			_ = stream.Close()
		}
	}()
	if err := stream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := protocol.WriteControl(stream, protocol.MessageBindVNetChannel, binding); err != nil {
		return nil, err
	}
	envelope, err := protocol.ReadControl(stream)
	if err != nil {
		return nil, err
	}
	if envelope.Type != protocol.MessageVNetBindResult {
		return nil, errors.New("unexpected VNet bind response")
	}
	var result protocol.VNetBindResult
	if err := protocol.DecodePayload(envelope, &result); err != nil {
		return nil, err
	}
	if result.Status != protocol.LinkStatusAccepted || result.PoolGeneration != binding.PoolGeneration ||
		result.ChannelIndex != binding.ChannelIndex {
		return nil, errors.New("VNet channel binding was rejected")
	}
	if err := stream.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	if !stop() {
		return nil, ctx.Err()
	}
	accepted = true
	return stream, nil
}
