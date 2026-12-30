package server

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

// controlSession carries the authenticated scope of one control reader.
type controlSession struct {
	logger         *logging.Logger
	clientID       string
	sessionID      string
	writer         *control.Writer
	authentication authentication.Context
	applied        *appliedConfiguration
	capabilities   []protocol.Capability
	advertised     []protocol.Capability
}

func (s *Service) serveControlMessages(
	connection net.Conn, session *controlSession, needsConfiguration bool, onConfigurationApplied func(),
) (gracefullyClosed bool, err error) {
	clientID, sessionID, writer := session.clientID, session.sessionID, session.writer
	finishConfiguration := func(requestID string, result protocol.SyncConfigurationResult) error {
		if err := writer.WriteWithRequestID(
			protocol.MessageSyncConfigurationResult,
			requestID,
			result,
		); err != nil {
			return err
		}
		if !needsConfiguration {
			return nil
		}
		if err := connection.SetDeadline(time.Time{}); err != nil {
			return fmt.Errorf("clear initial configuration deadline: %w", err)
		}
		if !s.clientRegistry.Activate(clientID, sessionID, time.Now()) {
			return errors.New("initialized client session is no longer current")
		}
		needsConfiguration = false
		writer.Ready()
		s.proxyRegistry.Activate(clientID, sessionID)
		if onConfigurationApplied != nil {
			onConfigurationApplied()
		}
		return nil
	}
	for {
		envelope, err := protocol.ReadControl(connection)
		if err != nil {
			return false, err
		}
		if needsConfiguration && envelope.Type != protocol.MessageSyncConfiguration {
			return false, fmt.Errorf(
				"expected initial %s, got %s",
				protocol.MessageSyncConfiguration,
				envelope.Type,
			)
		}
		switch envelope.Type {
		case protocol.MessagePing:
			if err := s.handleHeartbeat(session, envelope); err != nil {
				return false, err
			}
		case protocol.MessageCloseSession:
			return s.handleCloseSession(session, envelope)
		case protocol.MessageVNetStatus, protocol.MessageVNetPeerStatus, protocol.MessageVNetPeerFlowOpen, protocol.MessageVNetPeerFlowClose:
			if err := s.handleVNetMessage(session, envelope); err != nil {
				return false, err
			}
		case protocol.MessageSyncConfiguration:
			result, err := s.synchronizeConfiguration(session, envelope)
			if session.applied != nil && errors.Is(err, errConfigurationRejected) {
				continue // The rejection was delivered; keep serving the applied configuration.
			}
			if err != nil {
				return false, err
			}
			if err := finishConfiguration(envelope.RequestID, result); err != nil {
				return false, err
			}
		case protocol.MessageRequestForwardLink, protocol.MessageCancelForwardLink, protocol.MessageForwardLinkFailed, protocol.MessageLinkFailed:
			if err := s.handleLinkMessage(session, envelope); err != nil {
				return false, err
			}
		case protocol.MessageManagedConfigPrepared,
			protocol.MessageManagedConfigApplied:
			if session.authentication.Mode != authentication.ModeManaged {
				return false, errors.New("non-managed client sent managed configuration status")
			}
			var status protocol.ManagedConfigStatus
			if err := protocol.DecodePayload(envelope, &status); err != nil {
				return false, err
			}
			if !s.publishManagedStatus(
				clientID,
				sessionID,
				envelope.Type,
				status,
			) {
				return false, errors.New("unexpected managed configuration status")
			}
		default:
			return false, fmt.Errorf("unsupported control message %q", envelope.Type)
		}
	}
}

func (s *Service) handleHeartbeat(session *controlSession, envelope protocol.Envelope) error {
	clientID, sessionID, writer := session.clientID, session.sessionID, session.writer
	var heartbeat protocol.Heartbeat
	if err := protocol.DecodePayload(envelope, &heartbeat); err != nil {
		return err
	}
	heartbeatAccepted, reactivated := s.clientRegistry.Heartbeat(
		clientID,
		sessionID,
		heartbeat.Sequence,
		time.Now(),
	)
	if !heartbeatAccepted {
		return errors.New("control session is no longer current")
	}
	if reactivated {
		s.proxyRegistry.Activate(clientID, sessionID)
	}
	session.logger.TraceWithField(
		"heartbeat ping received",
		"sequence",
		heartbeat.Sequence,
	)
	if err := writer.Write(protocol.MessagePong, heartbeat); err != nil {
		return err
	}
	if reactivated && s.vnetRuntime != nil {
		if err := s.vnetRuntime.resume(clientID, sessionID); err != nil {
			return fmt.Errorf("resume VNet session: %w", err)
		}
	}
	session.logger.TraceWithField(
		"heartbeat pong sent",
		"sequence",
		heartbeat.Sequence,
	)

	return nil
}

func (s *Service) handleCloseSession(session *controlSession, envelope protocol.Envelope) (bool, error) {
	clientID, sessionID, writer := session.clientID, session.sessionID, session.writer
	var closeSession protocol.CloseSession
	if err := protocol.DecodePayload(envelope, &closeSession); err != nil {
		return false, err
	}
	if closeSession.SessionID != sessionID {
		return false, errors.New("close session ID does not match the current session")
	}
	if closeSession.Reason != protocol.CloseReasonClientShutdown {
		return false, errors.New("invalid close session reason")
	}
	session.logger.TraceWithField(
		"close session received",
		"reason",
		closeSession.Reason,
	)
	// Release every old-session owner before acknowledging restart readiness.
	if s.vnetRuntime != nil {
		s.vnetRuntime.detach(clientID, sessionID)
	}
	if s.forwardRegistry != nil {
		s.forwardRegistry.Remove(clientID, sessionID)
	}
	if s.proxyRegistry != nil {
		s.proxyRegistry.Remove(clientID, sessionID)
	}
	if s.clientRegistry != nil {
		s.clientRegistry.Remove(clientID, sessionID)
	}
	if err := writer.Write(protocol.MessageCloseAck, protocol.CloseAck{
		SessionID: sessionID,
	}); err != nil {
		return true, err
	}
	session.logger.Trace("close acknowledgment sent")
	return true, nil
}

func (s *Service) handleVNetMessage(session *controlSession, envelope protocol.Envelope) error {
	clientID, sessionID := session.clientID, session.sessionID
	if s.vnetRuntime == nil || !coll.SliceContains(session.capabilities, protocol.CapabilityVNetIPv4) {
		return errors.New("VNet status received without negotiated capability")
	}
	if envelope.Type != protocol.MessageVNetStatus && !coll.SliceContains(session.capabilities, protocol.CapabilityVNetP2PQUIC) {
		return errors.New("VNet peer message received without negotiated capability")
	}
	switch envelope.Type {
	case protocol.MessageVNetStatus:
		var status protocol.VNetStatus
		if err := protocol.DecodePayload(envelope, &status); err != nil {
			return err
		}
		if !status.Valid() {
			return fmt.Errorf("%w: invalid VNet status", protocol.ErrInvalidControlMessage)
		}
		if err := s.vnetRuntime.activate(clientID, sessionID, status); err != nil {
			return fmt.Errorf("activate VNet channel pool: %w", err)
		}
		session.logger.InfoWithFields("VNet status updated", map[string]any{
			"event": "vnet_status", "state": status.State, "code": status.Code,
			"config_generation": status.ConfigGeneration,
			"pool_generation":   status.PoolGeneration,
		})
	case protocol.MessageVNetPeerStatus:
		var status protocol.VNetPeerStatus
		if err := protocol.DecodePayload(envelope, &status); err != nil {
			return err
		}
		if status.PeerGeneration == 0 || status.PeerClientID == clientID || config.ValidateClientID(status.PeerClientID) != nil ||
			!status.Valid() {
			return fmt.Errorf("%w: invalid VNet peer status", protocol.ErrInvalidControlMessage)
		}
		if err := s.vnetRuntime.peerStatus(clientID, sessionID, status); err != nil {
			return fmt.Errorf("update VNet peer status: %w", err)
		}
	case protocol.MessageVNetPeerFlowOpen, protocol.MessageVNetPeerFlowClose:
		var flow protocol.VNetPeerFlow
		if err := protocol.DecodePayload(envelope, &flow); err != nil {
			return err
		}
		if flow.PeerGeneration == 0 || flow.PeerClientID == clientID || config.ValidateClientID(flow.PeerClientID) != nil {
			return fmt.Errorf("%w: invalid VNet peer flow identity", protocol.ErrInvalidControlMessage)
		}
		metadata := packetdata.Flow{Protocol: flow.Protocol, TCPFlags: flow.TCPFlags}
		if envelope.Type == protocol.MessageVNetPeerFlowClose {
			if !metadata.IsTCPReset() || flow.TCPFlags != packetdata.TCPResetFlag {
				return errors.New("invalid VNet peer flow reset")
			}
		} else if !metadata.IsTCPStart() && !(flow.Protocol == packetdata.ProtocolUDP && flow.TCPFlags == 0) {
			return errors.New("invalid VNet peer flow registration")
		}
		if err := s.vnetRuntime.updatePeerFlow(clientID, sessionID, flow); err != nil {
			s.vnetRuntime.failPeerPair(clientID, flow.PeerClientID, flow.PeerGeneration, "flow_rejected")
		}

	}
	return nil
}

func (s *Service) handleLinkMessage(session *controlSession, envelope protocol.Envelope) error {
	clientID, sessionID, writer := session.clientID, session.sessionID, session.writer
	if (envelope.Type == protocol.MessageCancelForwardLink || envelope.Type == protocol.MessageForwardLinkFailed) &&
		!protocol.SupportsForward(session.capabilities) {
		return errors.New("Forward notification without negotiated capability")
	}
	switch envelope.Type {
	case protocol.MessageRequestForwardLink:
		var request protocol.RequestForwardLink
		if err := protocol.DecodePayload(envelope, &request); err != nil {
			return err
		}
		if s.forwardRegistry == nil {
			return errors.New("Forward Registry is unavailable")
		}
		if protocol.ValidateControlID(request.RequestID) != nil || protocol.ValidateControlID(request.BindingID) != nil ||
			config.ValidateResourceName(request.Name) != nil {
			return errors.New("invalid Forward request identity")
		}
		if !request.Type.Negotiated(session.capabilities) {
			return errors.New("Forward request without negotiated capability")
		}
		s.authenticationBarrier.RLock()
		offer := s.forwardRegistry.Offer(clientID, sessionID, request)
		s.authenticationBarrier.RUnlock()
		if err := writer.Write(protocol.MessageForwardLinkOffer, offer); err != nil {
			return err
		}
	case protocol.MessageCancelForwardLink:
		var cancellation protocol.CancelForwardLink
		if err := protocol.DecodePayload(envelope, &cancellation); err != nil {
			return err
		}
		if protocol.ValidateControlID(cancellation.LinkID) != nil {
			return errors.New("invalid Forward cancellation link ID")
		}
		s.linkBroker.CancelForwardLink(clientID, sessionID, cancellation.LinkID)
	case protocol.MessageForwardLinkFailed, protocol.MessageLinkFailed:
		var failure protocol.LinkFailed
		if err := protocol.DecodePayload(envelope, &failure); err != nil {
			return err
		}
		if protocol.ValidateControlID(failure.LinkID) != nil || !failure.Code.Valid() {
			return errors.New("invalid link failure report")
		}
		direction := protocol.LinkDirectionProxy
		if envelope.Type == protocol.MessageForwardLinkFailed {
			direction = protocol.LinkDirectionForward
		}
		s.linkBroker.ReportFailure(clientID, sessionID, direction, failure)
		session.logger.WithField("link_id", failure.LinkID).TraceWithField(
			"link setup failed", "error_code", failure.Code,
		)
	}
	return nil
}
