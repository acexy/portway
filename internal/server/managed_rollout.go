package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/transport"
)

var errManagedDesiredChanged = errors.New("managed configuration superseded before commit")

type managedExchange interface {
	prepare(
		context.Context,
		protocol.ManagedConfigPrepare,
		protocol.ManagedConfigStatus,
	) error
	activate(context.Context, protocol.ManagedConfigActivate) error
	controlWriter() *control.Writer
}

func (exchange initialManagedExchange) controlWriter() *control.Writer { return exchange.writer }

type initialManagedExchange struct {
	connection net.Conn
	writer     *control.Writer
}

func (exchange initialManagedExchange) prepare(
	_ context.Context,
	preparation protocol.ManagedConfigPrepare,
	status protocol.ManagedConfigStatus,
) error {
	if err := exchange.writer.Write(protocol.MessageManagedConfigPrepare, preparation); err != nil {
		return err
	}
	return expectManagedStatus(
		exchange.connection,
		protocol.MessageManagedConfigPrepared,
		status,
	)
}

func (exchange initialManagedExchange) activate(
	_ context.Context,
	activation protocol.ManagedConfigActivate,
) error {
	if err := exchange.writer.Write(protocol.MessageManagedConfigActivate, activation); err != nil {
		return err
	}
	return expectManagedStatus(
		exchange.connection,
		protocol.MessageManagedConfigApplied,
		protocol.ManagedConfigStatus{Revision: activation.Revision, Digest: activation.Digest},
	)
}

type onlineManagedExchange struct {
	session *managedSession
}

func (exchange onlineManagedExchange) controlWriter() *control.Writer { return exchange.session.writer }

func (s *Service) initializeManagedSession(ctx context.Context, connection net.Conn, session *controlSession) error {
	clientID, sessionID, writer := session.clientID, session.sessionID, session.writer
	authenticationContext := session.authentication
	if err := connection.SetDeadline(time.Now().Add(controlHelloTimeout)); err != nil {
		return fmt.Errorf("set managed configuration deadline: %w", err)
	}
	for {
		s.authenticationBarrier.RLock()
		if !s.authenticationStore.IsCurrent(authenticationContext) {
			s.authenticationBarrier.RUnlock()
			return transport.ErrAuthentication
		}
		clientConfiguration, exists := s.configuration.managedClient(clientID)
		s.authenticationBarrier.RUnlock()
		if !exists {
			return errors.New("managed client configuration is unavailable")
		}

		declarations := config.ConfigurationDeclaration(clientConfiguration.Configuration.Revision,
			clientConfiguration.Configuration.Proxies, clientConfiguration.Configuration.Forwards)
		if validateConfigurationCapabilities(declarations, session.capabilities) != nil {
			return errors.New("managed configuration requires an unnegotiated capability")
		}
		// Prepare and Activate perform network I/O and must never hold the
		// authentication publication barrier.
		status, err := s.applyManagedConfiguration(
			ctx,
			connection,
			clientID,
			sessionID,
			writer,
			clientConfiguration,
			authenticationContext,
		)
		if errors.Is(err, errManagedDesiredChanged) {
			continue
		}
		if err != nil {
			return err
		}

		s.authenticationBarrier.RLock()
		latest, exists := s.configuration.managedClient(clientID)
		if !s.authenticationStore.IsCurrent(authenticationContext) {
			s.authenticationBarrier.RUnlock()
			return transport.ErrAuthentication
		}
		// Forward commit revalidates server-only restrictions. Repeating Prepare
		// for the same applied declaration would violate the client's revision check.
		if !exists || !reflect.DeepEqual(latest.Configuration, clientConfiguration.Configuration) {
			s.authenticationBarrier.RUnlock()
			continue
		}
		if s.needsVNetNegotiation(authenticationContext, session.advertised, session.capabilities) {
			s.authenticationBarrier.RUnlock()
			return errors.New("VNet membership requires a fresh handshake")
		}
		if !s.clientRegistry.CanActivate(clientID, sessionID, time.Now()) {
			s.authenticationBarrier.RUnlock()
			return errors.New("managed client session is no longer current")
		}
		// Serialize the initial commit with any online rollout that sees this session.
		current := newManagedSession(sessionID, connection, writer, authenticationContext)
		current.capabilities = session.capabilities
		current.advertised = session.advertised
		current.effectiveRevision.Store(status.Revision)
		current.mutex.Lock()
		defer current.mutex.Unlock()
		s.managed.register(clientID, current)
		s.authenticationBarrier.RUnlock()

		if err := writer.Write(protocol.MessageManagedConfigCommitted, status); err != nil {
			s.unregisterManagedSession(clientID, sessionID)
			return err
		}
		if err := connection.SetDeadline(time.Time{}); err != nil {
			s.unregisterManagedSession(clientID, sessionID)
			return fmt.Errorf("clear managed configuration deadline: %w", err)
		}
		if !s.clientRegistry.Activate(clientID, sessionID, time.Now()) {
			s.unregisterManagedSession(clientID, sessionID)
			return errors.New("managed client session expired during commit")
		}
		s.proxyRegistry.Activate(clientID, sessionID)
		return nil
	}
}

func (exchange onlineManagedExchange) prepare(
	ctx context.Context,
	preparation protocol.ManagedConfigPrepare,
	status protocol.ManagedConfigStatus,
) error {
	return exchange.session.requestStatus(
		ctx, protocol.MessageManagedConfigPrepare, preparation, protocol.MessageManagedConfigPrepared, status,
	)
}

func (exchange onlineManagedExchange) activate(
	ctx context.Context,
	activation protocol.ManagedConfigActivate,
) error {
	return exchange.session.requestStatus(
		ctx, protocol.MessageManagedConfigActivate, activation, protocol.MessageManagedConfigApplied,
		protocol.ManagedConfigStatus{Revision: activation.Revision, Digest: activation.Digest},
	)
}

func (s *Service) applyManagedGeneration(
	ctx context.Context,
	clientID string,
	sessionID string,
	preparation protocol.ManagedConfigPrepare,
	declarations protocol.SyncConfiguration,
	authenticationContext authentication.Context,
	exchange managedExchange,
	deactivate bool,
) error {
	status := protocol.ManagedConfigStatus{
		Revision: preparation.Revision,
		Digest:   preparation.Digest,
	}
	if err := exchange.prepare(ctx, preparation, status); err != nil {
		return err
	}
	var forwardTransaction *forwardregistry.SyncTransaction
	if s.forwardRegistry != nil {
		var forwardError *forwardregistry.SyncError
		forwardTransaction, forwardError = s.forwardRegistry.BeginSync(
			clientID,
			sessionID,
			exchange.controlWriter(),
			authenticationContext,
			config.DefaultForwardPermissionLimits().MaxLinks,
			declarations.Forwards,
		)
		if forwardError != nil {
			return fmt.Errorf(
				"prepare managed Forward configuration: %s: %s",
				forwardError.Code,
				forwardError.Message,
			)
		}
		defer forwardTransaction.Rollback()
		defer forwardTransaction.Retire()
	}
	if deactivate {
		s.proxyRegistry.Deactivate(clientID, sessionID)
	}
	if err := exchange.activate(ctx, protocol.ManagedConfigActivate{
		Revision: status.Revision, Digest: status.Digest, Forwards: forwardTransaction.Results(),
	}); err != nil {
		// The client may have already switched, even when its reply was lost.
		return err
	}
	// The reservation transaction serializes configuration and credential
	// publication with this callback. Do not reacquire the outer auth barrier.
	var commitError error
	coordinate := func(publish func() bool) bool {
		if err := ctx.Err(); err != nil {
			commitError = err
			return false
		}
		if !s.authenticationStore.IsCurrent(authenticationContext) {
			commitError = transport.ErrAuthentication
			return false
		}
		desired, exists := s.configuration.managedClient(clientID)
		if !exists || desired.Configuration.Revision != status.Revision {
			commitError = errManagedDesiredChanged
			return false
		}
		if forwardTransaction != nil {
			return forwardTransaction.CommitWith(publish)
		}
		return publish()
	}
	request := proxyregistry.SyncRequest{Revision: declarations.Revision, Proxies: declarations.Proxies}
	for _, proxy := range preparation.Proxies {
		if proxy.Type == protocol.ProxyTypeHTTP {
			if request.ManagedHTTPTargets == nil {
				request.ManagedHTTPTargets = make(map[string]config.EndpointConfig)
			}
			request.ManagedHTTPTargets[proxy.Name] = config.EndpointConfig{IP: proxy.LocalIP, Port: proxy.LocalPort}
		}
	}
	result := s.proxyRegistry.Sync(clientID, sessionID, request, coordinate)
	if result.Status != proxyregistry.SyncStatusApplied {
		if commitError != nil {
			return commitError
		}
		if result.Error != nil {
			return fmt.Errorf(
				"apply managed proxy configuration: %s: %s",
				result.Error.Code,
				result.Error.Message,
			)
		}
		return errors.New("apply managed proxy configuration: rejected")
	}
	if deactivate {
		if err := exchange.controlWriter().Write(protocol.MessageManagedConfigCommitted, status); err != nil {
			return err
		}
		s.proxyRegistry.CompleteRollout(clientID, sessionID)
	}
	return nil
}
