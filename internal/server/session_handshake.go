package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/buildinfo"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func (s *Service) handleConnection(ctx context.Context, inbound transport.Inbound) error {
	return s.handleAdmittedConnection(ctx, inbound, func() {})
}

func (s *Service) handleAdmittedConnection(
	ctx context.Context,
	inbound transport.Inbound,
	releaseAdmission func(),
) error {
	connection := inbound.Stream
	defer connection.Close()

	stopContextClose := context.AfterFunc(ctx, func() {
		connection.Close()
	})
	defer stopContextClose()

	if inbound.Role == protocol.RoleData {
		return s.handleDataConnection(ctx, inbound, releaseAdmission)
	}
	if inbound.Role != protocol.RoleControl {
		return fmt.Errorf("unsupported connection role %d", inbound.Role)
	}
	clientIdentification, err := exchangeClientIdentification(connection)
	if err != nil {
		return err
	}
	clientHello, err := readClientHello(inbound)
	if err != nil {
		return err
	}
	sessionID, err := control.NewID()
	if err != nil {
		return err
	}
	sessionLogger := s.logger.WithFields(map[string]any{
		"client_id":      clientHello.ClientID,
		"session_id":     sessionID,
		"client_version": clientIdentification.Version,
		"platform":       string(clientIdentification.OS) + "-" + string(clientIdentification.Arch),
		"hostname":       clientIdentification.Hostname,
	})
	sessionLogger.TraceWithFields("client hello received", map[string]any{
		"resume":         clientHello.ResumeSessionID != "",
		"remote_address": inbound.RemoteAddress,
	})
	s.authenticationBarrier.RLock()
	if !s.authenticationStore.Load().AuthorizesClient(inbound.Authentication, clientHello.ClientID) {
		s.authenticationBarrier.RUnlock()
		return rejectClientIdentity(connection)
	}
	resumed, _, previousConnection, sessionError := s.clientRegistry.RegisterAuthenticated(
		clientHello.ClientID,
		clientHello.ResumeSessionID,
		sessionID,
		connection,
		time.Now(),
		inbound.Authentication,
	)
	if sessionError != nil {
		s.authenticationBarrier.RUnlock()
		return rejectRegistration(connection, sessionLogger, *sessionError)
	}
	writer := control.NewInitializingWriter(connection, sessionLogger)
	maxActiveLinks := 0
	if inbound.Authentication.Mode == authentication.ModeGoverned {
		governed, _ := s.configuration.governedClient(clientHello.ClientID)
		maxActiveLinks = governed.Permissions.Proxies.Limits.MaxActiveLinks
	}
	retirePrevious := s.proxyRegistry.TransferSession(
		clientHello.ClientID, sessionID, writer, inbound.Authentication, maxActiveLinks,
	)
	s.authenticationBarrier.RUnlock()
	// The Session Registry now owns a bounded Initializing record, so this
	// connection no longer consumes the unaffiliated admission budget.
	releaseAdmission()
	if previousConnection != nil {
		_ = previousConnection.Close()
	}
	retirePrevious()

	session := &controlSession{
		clientID: clientHello.ClientID, sessionID: sessionID,
		writer: writer, logger: sessionLogger, authentication: inbound.Authentication,
		advertised:   clientHello.Capabilities,
		capabilities: s.negotiateCapabilities(clientHello.Capabilities, inbound.Authentication),
	}
	return s.serveRegisteredSession(ctx, inbound, session, resumed)
}

func (s *Service) serveRegisteredSession(ctx context.Context, inbound transport.Inbound, session *controlSession, resumed bool) error {
	connection := inbound.Stream
	clientID, sessionID, writer := session.clientID, session.sessionID, session.writer
	recoverableSession := resumed
	var deliverRejection bool
	defer func() {
		if recoverableSession {
			s.clientRegistry.Disconnect(clientID, sessionID, time.Now())
			s.proxyRegistry.Suspend(clientID, sessionID)
		} else {
			s.proxyRegistry.Remove(clientID, sessionID)
			s.clientRegistry.Remove(clientID, sessionID)
		}
		if s.forwardRegistry != nil {
			s.forwardRegistry.Remove(clientID, sessionID)
		}
		if deliverRejection {
			_ = finishControlSession(connection)
		}
	}()
	hello := protocol.ServerHello{
		ServerTimeUnixMS: time.Now().UnixMilli(),
		ClientID:         clientID,
		ManagementMode:   protocol.ManagementMode(session.authentication.Mode),
		SessionID:        sessionID,
		Resumed:          resumed,
		Capabilities:     session.capabilities,
	}
	if err := protocol.WriteControl(connection, protocol.MessageServerHello, hello); err != nil {
		session.logger.Error("failed to send server hello", err)
		return nil
	}
	vnetNegotiated := s.vnetRuntime != nil && coll.SliceContains(session.capabilities, protocol.CapabilityVNetIPv4)

	if err := connection.SetDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear control hello deadline: %w", err)
	}
	if session.authentication.Mode == authentication.ModeManaged {
		if err := s.initializeManagedSession(ctx, connection, session); err != nil {
			return err
		}
		recoverableSession = true
		defer s.unregisterManagedSession(clientID, sessionID)
		writer.Ready()
		if vnetNegotiated {
			s.vnetRuntime.attach(clientID, sessionID, inbound.Generation, session.authentication, writer,
				coll.SliceContains(session.capabilities, protocol.CapabilityVNetP2PQUIC))
			defer s.vnetRuntime.detach(clientID, sessionID)
			if err := s.vnetRuntime.assign(clientID, sessionID); err != nil {
				return fmt.Errorf("assign managed VNet session: %w", err)
			}
		}
	}

	established := func() {
		recoverableSession = true
		session.logger.WithComponent("session").InfoWithFields("control session established", map[string]any{
			"event": "control_session_established", "resumed": resumed,
		})
	}
	needsConfiguration := session.authentication.Mode != authentication.ModeManaged
	if needsConfiguration {
		if err := connection.SetDeadline(time.Now().Add(controlHelloTimeout)); err != nil {
			return fmt.Errorf("set initial proxy synchronization deadline: %w", err)
		}
	} else {
		established()
	}
	gracefullyClosed, err := s.serveControlMessages(connection, session, needsConfiguration, established)
	if gracefullyClosed {
		session.logger.Info("control session closed by client")
		if err == nil {
			err = finishControlSession(connection)
		}
	}
	if errors.Is(err, errConfigurationRejected) {
		// A rejected declaration ends this connection, not the original recovery window.
		deliverRejection = true
		return nil
	}
	if err != nil &&
		!errors.Is(err, io.EOF) &&
		!errors.Is(err, net.ErrClosed) &&
		ctx.Err() == nil {
		session.logger.WarnWithFields(
			"control session disconnected",
			err,
			map[string]any{
				"event":  "control_session_disconnected",
				"reason": "recoverable_error",
			},
		)
	}
	return nil
}

func exchangeClientIdentification(connection net.Conn) (protocol.ClientIdentification, error) {
	if err := connection.SetDeadline(time.Now().Add(controlHelloTimeout)); err != nil {
		return protocol.ClientIdentification{}, fmt.Errorf("set control hello deadline: %w", err)
	}

	if err := protocol.WriteControl(
		connection,
		protocol.MessageServerIdentification,
		protocol.ServerIdentification{
			Product: protocol.ProductServer,
			Version: buildinfo.Current().Version,
		},
	); err != nil {
		return protocol.ClientIdentification{}, fmt.Errorf("write server identification: %w", err)
	}
	envelope, err := protocol.ReadControl(connection)
	if err != nil {
		return protocol.ClientIdentification{}, err
	}
	if envelope.Type != protocol.MessageClientIdentification {
		return protocol.ClientIdentification{}, fmt.Errorf(
			"expected %s, got %s",
			protocol.MessageClientIdentification,
			envelope.Type,
		)
	}
	var clientIdentification protocol.ClientIdentification
	if err := protocol.DecodePayload(envelope, &clientIdentification); err != nil {
		return protocol.ClientIdentification{}, err
	}
	if err := protocol.ValidateClientIdentification(clientIdentification); err != nil {
		return protocol.ClientIdentification{}, fmt.Errorf("validate client identification: %w", err)
	}

	return clientIdentification, nil
}

func readClientHello(inbound transport.Inbound) (protocol.ClientHello, error) {
	connection := inbound.Stream
	envelope, err := protocol.ReadControl(connection)
	if err != nil {
		return protocol.ClientHello{}, err
	}
	if envelope.Type != protocol.MessageClientHello {
		return protocol.ClientHello{}, fmt.Errorf("expected %s, got %s", protocol.MessageClientHello, envelope.Type)
	}
	var clientHello protocol.ClientHello
	if err := protocol.DecodePayload(envelope, &clientHello); err != nil {
		return protocol.ClientHello{}, err
	}
	if err := protocol.ValidateCapabilities(clientHello.Capabilities); err != nil {
		return protocol.ClientHello{}, err
	}
	if clientHello.ResumeSessionID != "" && protocol.ValidateControlID(clientHello.ResumeSessionID) != nil {
		return protocol.ClientHello{}, errors.New("invalid resume session ID")
	}
	if err := config.ValidateClientID(clientHello.ClientID); err != nil {
		if inbound.Authentication.Mode != authentication.ModeShared {
			return protocol.ClientHello{}, rejectClientIdentity(connection)
		}
		if err := writeSessionError(connection, protocol.SessionError{
			Code:      protocol.SessionErrorInvalidClientID,
			Message:   err.Error(),
			Retryable: false,
		}); err == nil {
			_ = finishControlSession(connection)
		}
		return protocol.ClientHello{}, err
	}

	return clientHello, nil
}

func rejectClientIdentity(connection transport.Stream) error {
	if err := writeSessionError(connection, protocol.SessionError{
		Code: protocol.SessionErrorAuthenticationFailed, Message: transport.ErrAuthentication.Error(),
	}); err == nil {
		_ = finishControlSession(connection)
	}
	return transport.ErrAuthentication
}

func rejectRegistration(connection transport.Stream, sessionLogger *logging.Logger, sessionError protocol.SessionError) error {
	if err := writeSessionError(connection, sessionError); err != nil {
		sessionLogger.Error("failed to send client registration rejection", err)
		return nil
	}
	sessionLogger.WithComponent("session").WarnWithFields(
		"client registration rejected",
		nil,
		map[string]any{
			"event":      "client_registration_rejected",
			"error_code": sessionError.Code,
		},
	)
	return finishControlSession(connection)
}
