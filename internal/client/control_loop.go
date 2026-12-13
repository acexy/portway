package client

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet/system"
)

func (s *Service) runControlLoop(
	ctx context.Context,
	connection net.Conn,
	session *controlSession,
	heartbeat *heartbeatState,
) error {
	sessionID, writer, sessionLogger := session.hello.SessionID, session.writer, session.logger
	vnetNegotiated := coll.SliceContains(session.hello.Capabilities, protocol.CapabilityVNetIPv4)
	session.peerNegotiated = coll.SliceContains(session.hello.Capabilities, protocol.CapabilityVNetP2PQUIC)
	managed := session.hello.ManagementMode == protocol.ManagementModeManaged
	sessionContext, cancelSession := context.WithCancel(ctx)
	defer cancelSession()

	// The reader remains available during the bounded graceful-close window
	// after the process context is canceled so it can deliver close_ack.
	readerContext, cancelReader := context.WithCancel(context.WithoutCancel(ctx))
	// Business dispatch has one bounded slot; Pong updates bypass this queue.
	messages := make(chan protocol.Envelope, 1)
	readErrors := make(chan error, 1)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		readControlMessages(readerContext, connection, messages, readErrors, heartbeat)
	}()
	defer func() { cancelReader(); _ = connection.Close(); <-readerDone }()
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		if err := runHeartbeat(sessionContext, writer, heartbeat, sessionLogger); err != nil {
			select {
			case readErrors <- err:
			default:
			}
			cancelSession()
			_ = connection.Close()
		}
	}()
	defer func() { cancelSession(); <-heartbeatDone }()
	session.links = newLinkManager(
		sessionContext,
		sessionLogger,
		session.hello.ClientID,
		session.proxies,
		sessionID,
		writer,
		session.transport,
	)
	defer session.links.close()
	if !vnetNegotiated || !session.peerNegotiated || !managed {
		s.closeVNetManager()
		s.vnetPeerRuntime.close()
	}
	if vnetNegotiated && managed {
		session.vnet = s.attachVNetManager(
			ctx, s.logger.WithComponent("vnet"), session.hello.ClientID,
			sessionID, writer, session.transport, s.configuration.Transport.ServerAddress,
		)
		defer session.vnet.detachSession()
	}

	gracefulClose := func() {
		cancelSession()
		<-heartbeatDone
		if session.pending != nil {
			session.pending.close()
		}
		session.links.close()
		s.closeControlSession(connection, messages, readErrors, sessionID, sessionLogger, writer)
	}
	for {
		select {
		case <-ctx.Done():
			gracefulClose()
			return nil
		case <-session.commitTimeout:
			return errors.New("managed configuration commit timed out")
		case err := <-vnetFailures(session.vnet):
			if errors.Is(err, system.ErrElevationRequired) {
				gracefulClose()
			}
			return err
		case err := <-readErrors:
			return err
		case envelope, ok := <-messages:
			if !ok {
				select {
				case err := <-readErrors:
					return err
				default:
				}
				return errors.New("control message reader stopped")
			}
			if err := session.dispatch(sessionContext, envelope); err != nil {
				return err
			}
		}
	}
}

func vnetFailures(manager *clientVNetManager) <-chan error {
	if manager == nil {
		return nil
	}
	return manager.failures
}

func (s *Service) closeControlSession(
	connection net.Conn,
	messages <-chan protocol.Envelope,
	readErrors <-chan error,
	sessionID string,
	sessionLogger *logging.Logger,
	writer *control.Writer,
) {
	deadline := time.Now().Add(gracefulCloseTimeout)
	if err := connection.SetDeadline(deadline); err != nil {
		sessionLogger.Error("failed to set graceful close deadline", err)
		return
	}
	if err := writer.WriteUntil(deadline, protocol.MessageCloseSession, protocol.CloseSession{
		SessionID: sessionID,
		Reason:    protocol.CloseReasonClientShutdown,
	}); err != nil {
		sessionLogger.Error("failed to send close session", err)
		return
	}
	sessionLogger.Trace("close session sent")

	envelope, err := waitCloseAcknowledgment(messages, readErrors, deadline)
	if err != nil {
		reason := "read_failed"
		if errors.Is(err, os.ErrDeadlineExceeded) {
			reason = "timeout"
		}
		sessionLogger.WarnWithFields("control session close unconfirmed", err, map[string]any{"reason": reason})
		return
	}
	var acknowledgment protocol.CloseAck
	if err := protocol.DecodePayload(envelope, &acknowledgment); err != nil {
		sessionLogger.Error("failed to decode close acknowledgment", err)
		return
	}
	if acknowledgment.SessionID != sessionID {
		sessionLogger.Error(
			"close acknowledgment contained an unexpected session ID",
			errors.New("session ID mismatch"),
		)
		return
	}
	sessionLogger.Info("control session close acknowledged")
}

func waitCloseAcknowledgment(
	messages <-chan protocol.Envelope,
	readErrors <-chan error,
	deadline time.Time,
) (protocol.Envelope, error) {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	// The sole reader publishes messages before its terminal error. Drain only
	// the current queue snapshot so unrelated traffic cannot extend the deadline.
	queuedAcknowledgment := func() (protocol.Envelope, bool) {
		for range len(messages) {
			envelope := <-messages
			if envelope.Type == protocol.MessageCloseAck {
				return envelope, true
			}
		}
		return protocol.Envelope{}, false
	}
	for {
		select {
		case envelope, ok := <-messages:
			if !ok {
				select {
				case err := <-readErrors:
					return protocol.Envelope{}, err
				default:
					return protocol.Envelope{}, io.EOF
				}
			}
			if envelope.Type == protocol.MessageCloseAck {
				return envelope, nil
			}
		case err := <-readErrors:
			if envelope, ok := queuedAcknowledgment(); ok {
				return envelope, nil
			}
			return protocol.Envelope{}, err
		case <-timer.C:
			if envelope, ok := queuedAcknowledgment(); ok {
				return envelope, nil
			}
			return protocol.Envelope{}, os.ErrDeadlineExceeded
		}
	}
}

func readControlMessages(
	ctx context.Context,
	connection net.Conn,
	messages chan<- protocol.Envelope,
	readErrors chan<- error,
	heartbeat *heartbeatState,
) {
	defer close(messages)

	for {
		envelope, err := protocol.ReadControl(connection)
		if err != nil {
			select {
			case readErrors <- classifyControlProtocolError(err):
			case <-ctx.Done():
			}
			return
		}
		if envelope.Type == protocol.MessagePong {
			if err := heartbeat.accept(envelope, time.Now()); err != nil {
				select {
				case readErrors <- err:
				case <-ctx.Done():
				}
				return
			}
			continue
		}
		select {
		case messages <- envelope:
		case <-ctx.Done():
			return
		}
	}
}
