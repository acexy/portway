package client

import (
	"context"
	"fmt"
	"net"
	"reflect"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

// pendingManagedConfiguration owns candidate resources until activation succeeds.
// The control loop remains responsible for acknowledgments and session shutdown.
type pendingManagedConfiguration struct {
	proxies  []config.ProxyConfig
	forwards *forwardManager
	status   protocol.ManagedConfigStatus
}

func (session *controlSession) prepareManagedConfiguration(
	ctx context.Context,
	preparation protocol.ManagedConfigPrepare,
) (*pendingManagedConfiguration, error) {
	configuration, status, err := validateManagedPreparation(preparation)
	if err != nil {
		return nil, err
	}
	if err := validateDeclarationCapabilities(configuration.Proxies, configuration.Forwards, session.hello.Capabilities); err != nil {
		return nil, err
	}
	pending := session.pending
	if pending != nil {
		if status != pending.status {
			return nil, fmt.Errorf("%w: conflicting managed configuration rollout is pending", transport.ErrProtocol)
		}
		return pending, nil
	}
	if status.Revision <= session.managedStatus.Revision {
		return nil, fmt.Errorf("%w: managed configuration revision must increase", transport.ErrProtocol)
	}
	return &pendingManagedConfiguration{
		proxies: configuration.Proxies,
		forwards: newForwardManager(
			ctx, session.logger, session.hello.ClientID, session.hello.SessionID,
			session.writer, session.transport, configuration.Forwards,
		),
		status: status,
	}, nil
}

func (pending *pendingManagedConfiguration) activate(
	session *controlSession,
	activation protocol.ManagedConfigActivate,
) (*forwardManager, error) {
	if activation.Revision != pending.status.Revision || activation.Digest != pending.status.Digest || activation.Forwards == nil {
		return session.forwards, fmt.Errorf("%w: managed configuration activation mismatch", transport.ErrProtocol)
	}
	next, err := replaceManagedForwardRuntime(session.forwards, pending.forwards, activation.Forwards)
	if err != nil {
		return next, err
	}
	session.publishManagedProxies(pending.proxies, pending.status)
	// The preparation digest does not cover the server-issued Forward bindings.
	session.managedBindings = activation.Forwards
	// The caller now owns the active manager, including acknowledgment failures.
	pending.forwards = nil
	return next, nil
}

func (pending *pendingManagedConfiguration) close() {
	if pending.forwards != nil {
		pending.forwards.close()
		pending.forwards = nil
	}
}

func replaceManagedForwardRuntime(
	current *forwardManager,
	candidate *forwardManager,
	bindings []protocol.ForwardResult,
) (*forwardManager, error) {
	if err := candidate.applyBindings(bindings); err != nil {
		return current, fmt.Errorf("%w: %v", transport.ErrProtocol, err)
	}
	// The old listeners must release unchanged addresses before the candidate
	// generation can bind them. From this point, failures are fail-closed and
	// the control session reconnects to converge on the desired generation.
	if current != nil {
		current.close()
	}
	if err := candidate.bind(); err != nil {
		candidate.close()
		return nil, err
	}
	return candidate, nil
}

// Initial synchronization shares the handshake deadline. A new preparation
// may supersede an applied generation before the first commit.
func (session *controlSession) receiveManagedConfiguration(ctx context.Context, connection net.Conn) error {
	for {
		envelope, err := protocol.ReadControl(connection)
		if err != nil {
			return classifyControlProtocolError(err)
		}
		switch {
		case session.pending != nil:
			if envelope.Type != protocol.MessageManagedConfigActivate {
				return fmt.Errorf("%w: expected managed activation, got %s", transport.ErrProtocol, envelope.Type)
			}
		case envelope.Type == protocol.MessageManagedConfigCommitted && session.forwards != nil:
			return session.commitManaged(envelope)
		case envelope.Type != protocol.MessageManagedConfigPrepare:
			return fmt.Errorf("%w: unexpected managed initialization message %s", transport.ErrProtocol, envelope.Type)
		}
		if err := session.handleManaged(ctx, envelope); err != nil {
			return err
		}
	}
}

func (session *controlSession) handleManaged(ctx context.Context, envelope protocol.Envelope) error {
	if session.hello.ManagementMode != protocol.ManagementModeManaged {
		return fmt.Errorf("%w: unmanaged session received managed configuration", transport.ErrProtocol)
	}
	switch envelope.Type {
	case protocol.MessageManagedConfigPrepare:
		var preparation protocol.ManagedConfigPrepare
		if err := protocol.DecodePayload(envelope, &preparation); err != nil {
			return classifyControlProtocolError(err)
		}
		candidate, err := session.prepareManagedConfiguration(ctx, preparation)
		if err != nil {
			return err
		}
		session.pending = candidate
		return session.writer.Write(protocol.MessageManagedConfigPrepared, candidate.status)
	case protocol.MessageManagedConfigActivate:
		var activation protocol.ManagedConfigActivate
		if err := protocol.DecodePayload(envelope, &activation); err != nil {
			return classifyControlProtocolError(err)
		}
		if session.pending == nil {
			status := protocol.ManagedConfigStatus{Revision: activation.Revision, Digest: activation.Digest}
			if status.Revision == 0 || status != session.managedStatus ||
				!reflect.DeepEqual(activation.Forwards, session.managedBindings) {
				return fmt.Errorf("%w: unexpected managed configuration activation", transport.ErrProtocol)
			}
			return session.writer.Write(protocol.MessageManagedConfigApplied, session.managedStatus)
		}
		var err error
		session.forwards, err = session.pending.activate(session, activation)
		if err != nil {
			return err
		}
		session.pending = nil
		session.logger.InfoWithField("managed configuration applied", "revision", activation.Revision)
		return session.writer.Write(protocol.MessageManagedConfigApplied, session.managedStatus)
	default:
		return fmt.Errorf("%w: unexpected managed message %s", transport.ErrProtocol, envelope.Type)
	}
}

func (session *controlSession) commitManaged(envelope protocol.Envelope) error {
	if err := validateManagedCommit(envelope, session.managedStatus); err != nil {
		return err
	}
	session.forwards.serve()
	session.logger.InfoWithField("managed configuration committed", "revision", session.managedStatus.Revision)
	return nil
}

func validateManagedCommit(envelope protocol.Envelope, expected protocol.ManagedConfigStatus) error {
	var status protocol.ManagedConfigStatus
	if err := protocol.DecodePayload(envelope, &status); err != nil {
		return classifyControlProtocolError(err)
	}
	if status != expected {
		return fmt.Errorf("%w: managed configuration commit mismatch", transport.ErrProtocol)
	}
	return nil
}

func validateManagedPreparation(
	preparation protocol.ManagedConfigPrepare,
) (config.ManagedConfiguration, protocol.ManagedConfigStatus, error) {
	if preparation.Revision == 0 || preparation.Digest == "" {
		return config.ManagedConfiguration{}, protocol.ManagedConfigStatus{}, fmt.Errorf(
			"%w: invalid managed configuration generation",
			transport.ErrProtocol,
		)
	}
	digest, err := protocol.ManagedConfigurationDigest(preparation.Proxies, preparation.Forwards)
	if err != nil {
		return config.ManagedConfiguration{}, protocol.ManagedConfigStatus{}, fmt.Errorf("%w: %v", transport.ErrProtocol, err)
	}
	if digest != preparation.Digest {
		return config.ManagedConfiguration{}, protocol.ManagedConfigStatus{}, fmt.Errorf(
			"%w: managed configuration digest mismatch",
			transport.ErrProtocol,
		)
	}
	proxies := coll.SliceCollect(preparation.Proxies, func(managedProxy protocol.ManagedProxy) config.ProxyConfig {
		return config.ProxyConfig{
			Name:  managedProxy.Name,
			Type:  managedProxy.Type,
			Local: config.EndpointConfig{IP: managedProxy.LocalIP, Port: managedProxy.LocalPort},
			Public: config.ProxyPublicConfig{
				Port: managedProxy.RemotePort, Domain: managedProxy.Domain,
				Schemes: append([]protocol.HTTPPublicScheme(nil), managedProxy.PublicSchemes...),
			},
		}
	})
	forwards := coll.SliceCollect(preparation.Forwards, func(forward protocol.ManagedForward) config.ForwardConfig {
		return config.ForwardConfig{
			Name: forward.Name, Type: forward.Type,
			Listen: config.EndpointConfig{IP: forward.ListenIP, Port: forward.ListenPort},
			Target: config.EndpointConfig{IP: forward.TargetIP, Port: forward.TargetPort},
		}
	})
	configuration := config.ManagedConfiguration{Revision: preparation.Revision, Proxies: proxies, Forwards: forwards}
	if err := config.ValidateManagedConfiguration(configuration); err != nil {
		return config.ManagedConfiguration{}, protocol.ManagedConfigStatus{}, fmt.Errorf(
			"%w: validate managed configuration: %v", transport.ErrProtocol, err,
		)
	}
	return configuration, protocol.ManagedConfigStatus{Revision: preparation.Revision, Digest: preparation.Digest}, nil
}
