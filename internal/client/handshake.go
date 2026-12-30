package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/buildinfo"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
	"github.com/acexy/portway/internal/vnet/system"
)

func (s *Service) runControlSession(
	ctx context.Context,
	resumeSessionID string,
	recoveryDeadline time.Time,
) (sessionID string, established bool, stable bool, err error) {
	setupDeadline := time.Now().Add(controlSetupTimeout)
	if !recoveryDeadline.IsZero() && recoveryDeadline.Before(setupDeadline) {
		setupDeadline = recoveryDeadline
	}
	setupContext, cancelSetup := context.WithDeadline(ctx, setupDeadline)
	defer cancelSetup()
	setupDeadline, _ = setupContext.Deadline()
	transportSession, err := s.transport.Connect(setupContext)
	if err != nil {
		return "", false, false, err
	}
	defer transportSession.Close()
	connection := transportSession.ControlStream()

	stopHelloContextClose := context.AfterFunc(setupContext, func() {
		connection.Close()
	})
	defer stopHelloContextClose()

	if err := connection.SetDeadline(minDeadline(time.Now().Add(controlHelloTimeout), setupDeadline)); err != nil {
		return "", false, false, fmt.Errorf("set control hello deadline: %w", err)
	}
	serverIdentification, err := s.exchangeIdentification(connection)
	if err != nil {
		return "", false, false, err
	}
	serverHello, err := s.exchangeHello(connection, resumeSessionID)
	if err != nil {
		return "", false, false, err
	}
	// The server has already replaced a resumed identity. Every later failure
	// must retain that identity without claiming completed initialization.
	if serverHello.Resumed {
		defer func() {
			if sessionID == "" {
				sessionID = serverHello.SessionID
			}
		}()
	}
	if err := connection.SetDeadline(minDeadline(time.Now().Add(controlHelloTimeout), setupDeadline)); err != nil {
		return "", false, false, fmt.Errorf("set proxy registration deadline: %w", err)
	}
	sessionLogger := s.logger.WithFields(map[string]any{
		"client_id":  serverHello.ClientID,
		"session_id": serverHello.SessionID,
	})

	received := time.Now()
	offset := received.Sub(time.UnixMilli(serverHello.ServerTimeUnixMS))
	if offset.Abs() > 5*time.Second {
		sessionLogger.WithField("clock_offset_ms", offset.Milliseconds()).Warn("server clock differs from local clock", nil)
	}
	session := &controlSession{
		helloReceived: received,
		hello:         serverHello,
		logger:        sessionLogger,
		writer:        control.NewSessionWriter(connection, sessionLogger),
		transport:     transportSession,
		proxies:       s.configuration.Proxies,
	}
	defer session.closeForwards()
	if err := s.initializeConfiguration(ctx, connection, session); err != nil {
		return "", false, false, err
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return "", false, false, fmt.Errorf("clear control hello deadline: %w", err)
	}
	if !stopHelloContextClose() {
		return "", false, false, setupContext.Err()
	}
	cancelSetup()

	sessionLogger.TraceWithField("server hello received", "resumed", serverHello.Resumed)
	sessionLogger.InfoWithFields("control session established", map[string]any{
		"event":   "control_session_established",
		"resumed": serverHello.Resumed,
	})
	s.logServerVersion(serverIdentification.Version)
	heartbeat := newHeartbeatState(time.Now())
	loopError := s.runControlLoop(ctx, connection, session, heartbeat)
	return serverHello.SessionID, true, heartbeat.stable(), loopError
}

func (s *Service) exchangeIdentification(connection net.Conn) (protocol.ServerIdentification, error) {
	envelope, err := protocol.ReadControl(connection)
	if err != nil {
		return protocol.ServerIdentification{}, classifyControlProtocolError(err)
	}
	if envelope.Type != protocol.MessageServerIdentification {
		return protocol.ServerIdentification{}, fmt.Errorf(
			"%w: expected %s, got %s",
			transport.ErrProtocol,
			protocol.MessageServerIdentification,
			envelope.Type,
		)
	}
	var serverIdentification protocol.ServerIdentification
	if err := protocol.DecodePayload(envelope, &serverIdentification); err != nil {
		return protocol.ServerIdentification{}, fmt.Errorf("%w: %w", transport.ErrProtocol, err)
	}
	if err := protocol.ValidateServerIdentification(serverIdentification); err != nil {
		return protocol.ServerIdentification{}, fmt.Errorf("%w: %w", transport.ErrProtocol, err)
	}
	if err := protocol.WriteControl(
		connection,
		protocol.MessageClientIdentification,
		s.identification,
	); err != nil {
		return protocol.ServerIdentification{}, err
	}
	s.logger.TraceWithField(
		"server identification accepted",
		"server_version",
		serverIdentification.Version,
	)

	return serverIdentification, nil
}

func (s *Service) exchangeHello(connection net.Conn, resumeSessionID string) (protocol.ServerHello, error) {
	capabilities := []protocol.Capability{
		protocol.CapabilityTCP,
		protocol.CapabilityUDP,
		protocol.CapabilityHTTP,
		protocol.CapabilityJSONControl,
		protocol.CapabilityTCPForward,
		protocol.CapabilityUDPForward,
	}
	if system.PlatformSupported() {
		capabilities = append(capabilities,
			protocol.CapabilityVNetIPv4,
			protocol.CapabilityVNetLoopback,
			protocol.CapabilityVNetP2PQUIC,
		)
	}
	if err := protocol.WriteControl(connection, protocol.MessageClientHello, protocol.ClientHello{
		ClientID:        s.configuration.Authentication.ClientID,
		ResumeSessionID: resumeSessionID,
		Capabilities:    capabilities,
	}); err != nil {
		return protocol.ServerHello{}, err
	}
	s.logger.TraceWithField(
		"client hello sent",
		"resume",
		resumeSessionID != "",
	)

	envelope, err := protocol.ReadControl(connection)
	if err != nil {
		return protocol.ServerHello{}, classifyControlProtocolError(err)
	}
	if envelope.Type == protocol.MessageSessionError {
		return protocol.ServerHello{}, decodeRemoteSessionError(envelope, resumeSessionID != "")
	}
	if envelope.Type != protocol.MessageServerHello {
		return protocol.ServerHello{}, fmt.Errorf(
			"%w: expected %s, got %s",
			transport.ErrProtocol,
			protocol.MessageServerHello,
			envelope.Type,
		)
	}
	var serverHello protocol.ServerHello
	if err := protocol.DecodePayload(envelope, &serverHello); err != nil {
		return protocol.ServerHello{}, fmt.Errorf("%w: %w", transport.ErrProtocol, err)
	}
	if config.ValidateClientID(serverHello.ClientID) != nil || serverHello.ClientID != s.configuration.Authentication.ClientID {
		return protocol.ServerHello{}, fmt.Errorf("%w: server returned an invalid or unexpected client ID", transport.ErrProtocol)
	}
	if serverHello.Resumed != (resumeSessionID != "") || protocol.ValidateControlID(serverHello.SessionID) != nil || serverHello.SessionID == resumeSessionID {
		return protocol.ServerHello{}, fmt.Errorf("%w: inconsistent server session identity", transport.ErrProtocol)
	}
	if err := protocol.ValidateCapabilities(serverHello.Capabilities); err != nil {
		return protocol.ServerHello{}, fmt.Errorf("%w: %w", transport.ErrProtocol, err)
	}
	for _, capability := range serverHello.Capabilities {
		if capability == protocol.CapabilityVNetIPv4 && serverHello.ManagementMode != protocol.ManagementModeManaged {
			return protocol.ServerHello{}, fmt.Errorf("%w: VNet requires a managed session", transport.ErrProtocol)
		}
		if !coll.SliceContains(capabilities, capability) {
			return protocol.ServerHello{}, fmt.Errorf("%w: server selected an unadvertised capability", transport.ErrProtocol)
		}
	}
	if serverHello.ServerTimeUnixMS <= 0 {
		return protocol.ServerHello{}, fmt.Errorf("%w: invalid server time", transport.ErrProtocol)
	}
	return serverHello, nil
}

func (s *Service) initializeConfiguration(ctx context.Context, connection net.Conn, session *controlSession) error {
	serverHello, writer := session.hello, session.writer
	if err := validateLocalDeclarations(
		serverHello.ManagementMode,
		len(s.configuration.Proxies),
		len(s.configuration.Forwards),
	); err != nil {
		return err
	}

	if serverHello.ManagementMode == protocol.ManagementModeManaged {
		return session.receiveManagedConfiguration(ctx, connection)
	}
	if err := validateDeclarationCapabilities(
		s.configuration.Proxies, s.configuration.Forwards,
		serverHello.Capabilities,
	); err != nil {
		return err
	}
	result, err := s.syncConfiguration(connection, writer)
	if err != nil {
		return err
	}
	if len(s.configuration.Forwards) == 0 {
		return nil
	}
	session.forwards = newForwardManager(
		ctx,
		s.logger,
		serverHello.ClientID,
		serverHello.SessionID,
		writer,
		session.transport,
		s.configuration.Forwards,
	)

	if err := session.forwards.applyBindings(result.Forwards); err != nil {
		return fmt.Errorf("%w: %v", transport.ErrProtocol, err)
	}
	if err := session.forwards.start(); err != nil {
		session.forwards.close()
		session.forwards = nil
		// Registration succeeded, but this process cannot serve its configuration.
		// Notify the server before closing the transport; expiry remains the fallback.
		if deadlineError := connection.SetDeadline(time.Now().Add(gracefulCloseTimeout)); deadlineError == nil {
			_ = writer.Write(protocol.MessageCloseSession, protocol.CloseSession{
				SessionID: serverHello.SessionID, Reason: protocol.CloseReasonClientShutdown,
			})
		}
		return transport.Permanent(err)
	}

	return nil
}

func validateLocalDeclarations(
	mode protocol.ManagementMode,
	proxyCount int,
	forwardCount int,
) error {
	switch mode {
	case protocol.ManagementModeShared, protocol.ManagementModeGoverned:
		if proxyCount == 0 && forwardCount == 0 {
			return transport.Permanent(errLocalDeclarationsRequired)
		}
	case protocol.ManagementModeManaged:
		if proxyCount != 0 || forwardCount != 0 {
			return transport.Permanent(errManagedLocalDeclarations)
		}
	default:
		return fmt.Errorf("%w: server returned unsupported management mode", transport.ErrProtocol)
	}
	return nil
}

func validateDeclarationCapabilities(
	proxies []config.ProxyConfig, forwards []config.ForwardConfig,
	capabilities []protocol.Capability,
) error {
	for _, proxy := range proxies {
		if !proxy.Type.Negotiated(capabilities) {
			return transport.Permanent(fmt.Errorf("server did not negotiate %s Proxy %q", proxy.Type, proxy.Name))
		}
	}
	for _, forward := range forwards {
		if !forward.Type.Negotiated(capabilities) {
			return transport.Permanent(fmt.Errorf(
				"server did not negotiate %s Forward %q",
				forward.Type,
				forward.Name,
			))
		}
	}
	return nil
}

func currentClientIdentification() (protocol.ClientIdentification, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return protocol.ClientIdentification{}, fmt.Errorf("get client hostname: %w", err)
	}
	identification := protocol.ClientIdentification{
		Product:  protocol.ProductClient,
		Version:  buildinfo.Current().Version,
		OS:       protocol.OperatingSystem(runtime.GOOS),
		Arch:     protocol.Architecture(runtime.GOARCH),
		Hostname: hostname,
	}
	if err := protocol.ValidateClientIdentification(identification); err != nil {
		return protocol.ClientIdentification{}, fmt.Errorf(
			"build client identification: %w",
			err,
		)
	}
	return identification, nil
}

func decodeRemoteSessionError(envelope protocol.Envelope, resuming bool) error {
	var response protocol.SessionError
	if err := protocol.DecodePayload(envelope, &response); err != nil {
		return classifyControlProtocolError(err)
	}
	if err := validateSessionErrorRetryable(response); err != nil {
		return err
	}
	if response.Code == protocol.SessionErrorAuthenticationFailed {
		return transport.ErrAuthentication
	}
	if !protocol.ValidErrorDetail(string(response.Code), response.Message) || (!resuming && response.Code == protocol.SessionErrorSessionExpired) {
		return fmt.Errorf("%w: unexpected session rejection", transport.ErrProtocol)
	}
	return &remoteSessionError{
		code:      response.Code,
		message:   response.Message,
		retryable: response.Retryable,
	}
}

func validateSessionErrorRetryable(response protocol.SessionError) error {
	var expected bool
	switch response.Code {
	case protocol.SessionErrorClientIDRecoveryPending,
		protocol.SessionErrorSessionExpired,
		protocol.SessionErrorServerCapacityReached:
		expected = true
	case protocol.SessionErrorAuthenticationFailed,
		protocol.SessionErrorInvalidClientID,
		protocol.SessionErrorClientIDAlreadyOnline,
		protocol.SessionErrorResumeSessionMismatch:
		expected = false
	default:
		return nil
	}
	if response.Retryable != expected {
		return fmt.Errorf(
			"%w: session error %q has invalid retryable value",
			transport.ErrProtocol,
			response.Code,
		)
	}
	return nil
}

func classifyControlProtocolError(err error) error {
	if errors.Is(err, protocol.ErrInvalidControlMessage) {
		return fmt.Errorf("%w: %w", transport.ErrProtocol, err)
	}
	return err
}

func minDeadline(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}
