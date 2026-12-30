package server

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

func (s *Service) applyManagedConfiguration(
	ctx context.Context,
	connection net.Conn,
	clientID string,
	sessionID string,
	writer *control.Writer,
	clientConfiguration config.ManagedClientConfig,
	authenticationContext authentication.Context,
) (protocol.ManagedConfigStatus, error) {
	preparation, declarations, err := managedConfigurationPayload(clientConfiguration)
	if err != nil {
		return protocol.ManagedConfigStatus{}, fmt.Errorf("build managed configuration: %w", err)
	}
	status := protocol.ManagedConfigStatus{Revision: preparation.Revision, Digest: preparation.Digest}
	return status, s.applyManagedGeneration(
		ctx,
		clientID,
		sessionID,
		preparation,
		declarations,
		authenticationContext,
		initialManagedExchange{connection: connection, writer: writer},
		false,
	)
}

func expectManagedStatus(
	connection net.Conn,
	messageType protocol.MessageType,
	expected protocol.ManagedConfigStatus,
) error {
	envelope, err := protocol.ReadControl(connection)
	if err != nil {
		return err
	}
	if envelope.Type != messageType {
		return fmt.Errorf("expected %s, got %s", messageType, envelope.Type)
	}
	var actual protocol.ManagedConfigStatus
	if err := protocol.DecodePayload(envelope, &actual); err != nil {
		return err
	}
	if actual != expected {
		return errors.New("managed configuration status does not match")
	}
	return nil
}

func newManagedSession(
	sessionID string,
	connection net.Conn,
	writer *control.Writer,
	authenticationContext authentication.Context,
) *managedSession {
	return &managedSession{
		sessionID:      sessionID,
		done:           make(chan struct{}),
		connection:     connection,
		writer:         writer,
		authentication: authenticationContext,
	}
}

func (s *Service) unregisterManagedSession(clientID string, sessionID string) {
	s.managed.unregister(clientID, sessionID)
}

func (s *Service) publishManagedStatus(
	clientID string,
	sessionID string,
	messageType protocol.MessageType,
	status protocol.ManagedConfigStatus,
) bool {
	return s.managed.publish(clientID, sessionID, messageType, status)
}

func managedConfigurationPayload(
	clientConfiguration config.ManagedClientConfig,
) (protocol.ManagedConfigPrepare, protocol.SyncConfiguration, error) {
	configuration := clientConfiguration.Configuration
	managedProxies := coll.SliceCollect(configuration.Proxies, func(proxyConfiguration config.ProxyConfig) protocol.ManagedProxy {
		return protocol.ManagedProxy{
			Name:       proxyConfiguration.Name,
			Type:       proxyConfiguration.Type,
			LocalIP:    proxyConfiguration.Local.IP,
			LocalPort:  proxyConfiguration.Local.Port,
			RemotePort: proxyConfiguration.Public.Port,
			Domain:     proxyConfiguration.Public.Domain,
			PublicSchemes: append(
				[]protocol.HTTPPublicScheme(nil),
				proxyConfiguration.Public.Schemes...,
			),
		}
	})
	managedForwards := coll.SliceCollect(configuration.Forwards, func(forward config.ForwardConfig) protocol.ManagedForward {
		return protocol.ManagedForward{
			Name: forward.Name, Type: forward.Type,
			ListenIP: forward.Listen.IP, ListenPort: forward.Listen.Port,
			TargetIP: forward.Target.IP, TargetPort: forward.Target.Port,
		}
	})
	declarations := config.ConfigurationDeclaration(configuration.Revision, configuration.Proxies, configuration.Forwards)
	if managedProxies == nil {
		managedProxies = []protocol.ManagedProxy{}
	}
	if managedForwards == nil {
		managedForwards = []protocol.ManagedForward{}
	}
	digest, err := protocol.ManagedConfigurationDigest(managedProxies, managedForwards)
	if err != nil {
		return protocol.ManagedConfigPrepare{}, protocol.SyncConfiguration{}, err
	}
	return protocol.ManagedConfigPrepare{
		Revision: configuration.Revision,
		Digest:   digest,
		Proxies:  managedProxies,
		Forwards: managedForwards,
	}, declarations, nil
}

func (s *Service) rolloutManagedConfiguration(
	ctx context.Context,
	clientID string,
	current *managedSession,
	configuration config.ManagedClientConfig,
) error {
	current.mutex.Lock()
	defer current.mutex.Unlock()
	if s.managed.get(clientID) != current {
		return nil
	}

	preparation, declarations, err := managedConfigurationPayload(configuration)
	if err != nil {
		return fmt.Errorf("build managed rollout: %w", err)
	}
	if validateConfigurationCapabilities(declarations, current.capabilities) != nil {
		return errors.New("managed rollout requires a fresh capability negotiation")
	}
	rolloutContext, cancel := context.WithTimeout(ctx, managedRolloutTimeout)
	defer cancel()
	// Enforce the overall deadline even during a blocked control write.
	stop := context.AfterFunc(rolloutContext, func() { _ = current.connection.Close() })
	defer stop()
	if err := s.applyManagedGeneration(
		rolloutContext,
		clientID,
		current.sessionID,
		preparation,
		declarations,
		current.authentication,
		onlineManagedExchange{session: current},
		true,
	); err != nil {
		return err
	}
	current.effectiveRevision.Store(preparation.Revision)
	return nil
}

func (session *managedSession) requestStatus(
	ctx context.Context,
	requestType protocol.MessageType,
	payload any,
	replyType protocol.MessageType,
	expected protocol.ManagedConfigStatus,
) error {
	pending := &managedStatusWait{
		messageType: replyType,
		received:    make(chan protocol.ManagedConfigStatus, 1),
	}
	session.pending.Store(pending)
	defer session.pending.Store(nil)
	if err := session.writer.Write(requestType, payload); err != nil {
		return err
	}
	select {
	case actual := <-pending.received:
		if actual != expected {
			return errors.New("managed configuration status does not match")
		}
		return nil
	case <-session.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}
