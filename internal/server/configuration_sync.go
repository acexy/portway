package server

import (
	"errors"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
)

// synchronizeConfiguration applies one complete declaration before session activation.
func (s *Service) synchronizeConfiguration(
	session *controlSession,
	envelope protocol.Envelope,
) (protocol.SyncConfigurationResult, error) {
	if session.authentication.Mode == authentication.ModeManaged {
		return protocol.SyncConfigurationResult{}, errors.New("managed clients cannot declare configuration")
	}
	var request protocol.SyncConfiguration
	if err := protocol.DecodePayload(envelope, &request); err != nil {
		var rejection *protocol.ConfigurationError
		switch err {
		case protocol.ErrTooManyProxies:
			rejection = configurationProxyError(&proxyregistry.Error{Code: proxyregistry.ErrorCapacityExceeded, Message: err.Error()})
		case protocol.ErrTooManyPublicSchemes:
			rejection = configurationProxyError(&proxyregistry.Error{Code: proxyregistry.ErrorInvalidProxy, Message: err.Error()})
		case protocol.ErrTooManyForwards:
			rejection = configurationForwardError(&forwardregistry.SyncError{Code: protocol.ForwardErrorLimitExceeded, Message: err.Error()})
		default:
			return protocol.SyncConfigurationResult{}, err
		}
		if session.applied != nil || request.Revision == 0 || envelope.RequestID == "" {
			rejection = invalidConfigurationRequest("invalid configuration declaration")
		}
		return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, rejection)
	}
	fingerprint, synchronizationError := session.checkDeclaration(envelope.RequestID, request)
	if synchronizationError != nil {
		return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, synchronizationError)
	}
	if session.applied != nil {
		s.logConfigurationSyncApplied(session, request, session.applied.result, true)
		return session.applied.result, nil
	}
	if rejection := validateConfigurationNames(request); rejection != nil {
		return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, rejection)
	}
	if rejection := validateConfigurationCapabilities(request, session.capabilities); rejection != nil {
		return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, rejection)
	}
	proxyRequest := proxyregistry.SyncRequest{
		Revision: request.Revision,
		Proxies:  request.Proxies,
	}
	maxActiveForwardLinks := 0
	if session.authentication.Mode == authentication.ModeGoverned {
		if rejection := s.validateGovernedForwardLimits(session.clientID, request.Forwards); rejection != nil {
			return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, rejection)
		}
		if result := s.validateGovernedProxies(session.clientID, proxyRequest); result != nil {
			rejection := configurationProxyError(result.Error)
			return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, rejection)
		}
		governed, _ := s.configuration.governedClient(session.clientID)
		maxActiveForwardLinks = governed.Permissions.Forwards.Limits.MaxActiveLinks
	}
	if s.forwardRegistry == nil {
		return protocol.SyncConfigurationResult{}, errors.New("Forward Registry is unavailable")
	}
	forwardTransaction, forwardError := s.forwardRegistry.BeginSync(
		session.clientID,
		session.sessionID,
		session.writer,
		session.authentication,
		maxActiveForwardLinks,
		request.Forwards,
	)
	if forwardError != nil {
		rejection := configurationForwardError(forwardError)
		return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, rejection)
	}
	defer forwardTransaction.Retire()
	proxyResult := s.proxyRegistry.Sync(
		session.clientID, session.sessionID, proxyRequest, forwardTransaction.CommitWith,
	)
	if proxyResult.Status != proxyregistry.SyncStatusApplied {
		forwardTransaction.Rollback()
		return s.rejectConfigurationSync(session, envelope.RequestID, request.Revision, configurationProxyError(proxyResult.Error))
	}
	result := protocol.SyncConfigurationResult{
		Revision: request.Revision,
		Status:   protocol.ConfigurationSyncStatusApplied,
		Proxies:  proxyResult.Proxies,
		Forwards: forwardTransaction.Results(),
	}
	session.applied = &appliedConfiguration{fingerprint: fingerprint, result: result}
	s.logConfigurationSyncApplied(session, request, result, false)
	return result, nil
}

func (s *Service) logConfigurationSyncRejected(
	session *controlSession,
	revision uint64,
	rejection *protocol.ConfigurationError,
) {
	if s.logger == nil || rejection == nil {
		return
	}
	s.logger.WithComponent("configuration_sync").WarnWithFields(
		"client configuration synchronization rejected",
		nil,
		map[string]any{
			"event":         "configuration_sync_rejected",
			"client_id":     session.clientID,
			"session_id":    session.sessionID,
			"result":        "rejected",
			"revision":      revision,
			"resource_kind": rejection.ResourceKind,
			"resource_name": rejection.ResourceName,
			"error_code":    rejection.Code,
			"retryable":     rejection.Retryable,
		},
	)
}

func (s *Service) logConfigurationSyncApplied(
	session *controlSession,
	request protocol.SyncConfiguration,
	result protocol.SyncConfigurationResult,
	replayed bool,
) {
	if s.logger == nil {
		return
	}
	proxyCounts := map[protocol.ProxyType]int{}
	for _, declaration := range request.Proxies {
		proxyCounts[declaration.Type]++
	}
	forwardCounts := map[protocol.ForwardType]int{}
	for _, declaration := range request.Forwards {
		forwardCounts[declaration.Type]++
	}
	s.logger.WithComponent("configuration_sync").InfoWithFields(
		"client configuration synchronized",
		map[string]any{
			"event":        "configuration_sync_applied",
			"client_id":    session.clientID,
			"session_id":   session.sessionID,
			"result":       result.Status,
			"revision":     result.Revision,
			"replayed":     replayed,
			"tcp_proxies":  proxyCounts[protocol.ProxyTypeTCP],
			"udp_proxies":  proxyCounts[protocol.ProxyTypeUDP],
			"http_proxies": proxyCounts[protocol.ProxyTypeHTTP],
			"tcp_forwards": forwardCounts[protocol.ForwardTypeTCP],
			"udp_forwards": forwardCounts[protocol.ForwardTypeUDP],
		},
	)
}

func validateConfigurationNames(request protocol.SyncConfiguration) *protocol.ConfigurationError {
	if len(request.Forwards) == 0 || len(request.Proxies) == 0 {
		return nil
	}
	names := make(map[string]struct{}, len(request.Proxies))
	for _, declaration := range request.Proxies {
		names[declaration.Name] = struct{}{}
	}
	for _, declaration := range request.Forwards {
		if _, exists := names[declaration.Name]; exists {
			return configurationForwardError(&forwardregistry.SyncError{
				Code: protocol.ForwardErrorInvalidForward, ForwardName: declaration.Name,
				Message: "Forward name duplicates a proxy name",
			})
		}
	}
	return nil
}

func validateConfigurationCapabilities(request protocol.SyncConfiguration, capabilities []protocol.Capability) *protocol.ConfigurationError {
	for _, declaration := range request.Proxies {
		if !declaration.Type.Negotiated(capabilities) {
			return &protocol.ConfigurationError{
				Code: protocol.ConfigurationErrorProxyTypeNotAllowed, ResourceKind: protocol.ConfigurationResourceProxy,
				ResourceName: declaration.Name, Message: "proxy capability is not negotiated",
			}
		}
	}
	for _, declaration := range request.Forwards {
		if !declaration.Type.Negotiated(capabilities) {
			return &protocol.ConfigurationError{
				Code: protocol.ConfigurationErrorForwardTypeNotAllowed, ResourceKind: protocol.ConfigurationResourceForward,
				ResourceName: declaration.Name, Message: "Forward capability is not negotiated",
			}
		}
	}
	return nil
}

func (s *Service) rejectConfigurationSync(
	session *controlSession,
	requestID string,
	revision uint64,
	rejection *protocol.ConfigurationError,
) (protocol.SyncConfigurationResult, error) {
	if rejection == nil {
		return protocol.SyncConfigurationResult{}, errors.New("missing configuration rejection reason")
	}
	if rejection.ResourceName != "" && config.ValidateResourceName(rejection.ResourceName) != nil {
		rejection.ResourceName = ""
	}
	if retryable, known := rejection.Code.RetryPolicy(); known {
		rejection.Retryable = retryable
	}
	s.logConfigurationSyncRejected(session, revision, rejection)
	if err := session.writer.WriteWithRequestID(
		protocol.MessageSyncConfigurationResult,
		requestID,
		protocol.SyncConfigurationResult{
			Revision: revision,
			Status:   protocol.ConfigurationSyncStatusRejected,
			Proxies:  []protocol.ProxyResult{},
			Forwards: []protocol.ForwardResult{},
			Error:    rejection,
		},
	); err != nil {
		return protocol.SyncConfigurationResult{}, err
	}
	return protocol.SyncConfigurationResult{}, errConfigurationRejected
}

func configurationProxyError(source *proxyregistry.Error) *protocol.ConfigurationError {
	if source == nil {
		return nil
	}
	return &protocol.ConfigurationError{
		Code: protocol.ConfigurationErrorCode(source.Code), Message: source.Message,
		ResourceKind: protocol.ConfigurationResourceProxy,
		ResourceName: source.ProxyName,
	}
}

func configurationForwardError(source *forwardregistry.SyncError) *protocol.ConfigurationError {
	if source == nil {
		return nil
	}
	return &protocol.ConfigurationError{
		Code: protocol.ConfigurationErrorCode(source.Code), Message: source.Message,
		ResourceKind: protocol.ConfigurationResourceForward,
		ResourceName: source.ForwardName,
	}
}
