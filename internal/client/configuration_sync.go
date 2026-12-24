package client

import (
	"fmt"
	"net"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func (s *Service) syncConfiguration(
	connection net.Conn,
	writer *control.Writer,
) (protocol.SyncConfigurationResult, error) {
	requestID, err := control.NewID()
	if err != nil {
		return protocol.SyncConfigurationResult{}, err
	}
	request := config.ConfigurationDeclaration(1, s.configuration.Proxies, s.configuration.Forwards)
	if err := writer.WriteWithRequestID(
		protocol.MessageSyncConfiguration,
		requestID,
		request,
	); err != nil {
		return protocol.SyncConfigurationResult{}, err
	}
	envelope, err := protocol.ReadControl(connection)
	if err != nil {
		return protocol.SyncConfigurationResult{}, classifyControlProtocolError(err)
	}
	if envelope.Type != protocol.MessageSyncConfigurationResult || envelope.RequestID != requestID {
		return protocol.SyncConfigurationResult{}, fmt.Errorf(
			"%w: expected %s response for request %q",
			transport.ErrProtocol,
			protocol.MessageSyncConfigurationResult,
			requestID,
		)
	}
	var result protocol.SyncConfigurationResult
	if err := protocol.DecodePayload(envelope, &result); err != nil {
		return protocol.SyncConfigurationResult{}, classifyControlProtocolError(err)
	}
	if err := validateConfigurationResult(request, result); err != nil {
		return protocol.SyncConfigurationResult{}, err
	}
	return result, nil
}

func validateConfigurationResult(request protocol.SyncConfiguration, result protocol.SyncConfigurationResult) error {
	if result.Revision != request.Revision {
		return fmt.Errorf("%w: unexpected configuration revision", transport.ErrProtocol)
	}
	if result.Proxies == nil || result.Forwards == nil {
		return fmt.Errorf("%w: missing configuration result arrays", transport.ErrProtocol)
	}
	switch result.Status {
	case protocol.ConfigurationSyncStatusApplied:
		if result.Error != nil {
			return fmt.Errorf("%w: applied configuration contains an error", transport.ErrProtocol)
		}
		if len(result.Forwards) != len(request.Forwards) {
			return fmt.Errorf("%w: unexpected Forward result count", transport.ErrProtocol)
		}
		if !matchesProxyResults(request.Proxies, result.Proxies) {
			return fmt.Errorf("%w: Proxy results do not match declarations", transport.ErrProtocol)
		}
		return nil
	case protocol.ConfigurationSyncStatusRejected:
		if len(result.Proxies) != 0 || len(result.Forwards) != 0 ||
			result.Error == nil || !protocol.ValidErrorDetail(string(result.Error.Code), result.Error.Message) ||
			(result.Error.ResourceName != "" && config.ValidateResourceName(result.Error.ResourceName) != nil) ||
			(result.Error.ResourceKind != "" && result.Error.ResourceKind != protocol.ConfigurationResourceProxy &&
				result.Error.ResourceKind != protocol.ConfigurationResourceForward) {
			return fmt.Errorf(
				"%w: invalid configuration rejection",
				transport.ErrProtocol,
			)
		}
		if expected, known := result.Error.Code.RetryPolicy(); known && expected != result.Error.Retryable {
			return fmt.Errorf("%w: configuration error %q has invalid retryable value", transport.ErrProtocol, result.Error.Code)
		}
		return &configurationRegistrationError{
			code:         result.Error.Code,
			resourceKind: result.Error.ResourceKind,
			resourceName: result.Error.ResourceName,
			message:      result.Error.Message,
			retryable:    result.Error.Retryable,
		}
	default:
		return fmt.Errorf("%w: unknown configuration status", transport.ErrProtocol)
	}
}

func matchesProxyResults(declarations []protocol.ProxyDeclaration, results []protocol.ProxyResult) bool {
	if len(declarations) != len(results) {
		return false
	}
	remaining := make(map[string]protocol.ProxyDeclaration, len(declarations))
	for _, declaration := range declarations {
		remaining[declaration.Name] = declaration
	}
	for _, result := range results {
		declaration, exists := remaining[result.Name]
		if !exists || result.RemotePort != declaration.RemotePort || result.Domain != declaration.Domain ||
			(result.Status != protocol.ProxyStatusActive && result.Status != protocol.ProxyStatusUnchanged) {
			return false
		}
		delete(remaining, result.Name)
	}
	return true
}
