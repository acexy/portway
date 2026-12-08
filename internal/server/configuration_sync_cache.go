package server

import (
	"crypto/sha256"

	"github.com/acexy/golang-toolkit/util/json"
	"github.com/acexy/portway/internal/protocol"
)

// The control reader owns exactly one applied declaration until disconnect.
type appliedConfiguration struct {
	fingerprint [sha256.Size]byte
	result      protocol.SyncConfigurationResult
}

func (session *configurationSyncSession) checkDeclaration(requestID string, request protocol.SyncConfiguration) ([sha256.Size]byte, *protocol.ConfigurationError) {
	var fingerprint [sha256.Size]byte
	if err := protocol.ValidateRequestID(requestID); err != nil {
		return fingerprint, invalidConfigurationRequest(err.Error())
	}
	if request.Revision == 0 || request.Proxies == nil || request.Forwards == nil ||
		len(request.Proxies)+len(request.Forwards) == 0 {
		return fingerprint, invalidConfigurationRequest("expected positive revision and complete non-empty configuration")
	}
	payload, err := json.ToBytesError(request)
	if err != nil {
		return fingerprint, invalidConfigurationRequest("encode complete configuration")
	}
	fingerprint = sha256.Sum256(payload)
	if session.applied != nil && session.applied.fingerprint != fingerprint {
		return fingerprint, invalidConfigurationRequest("configuration differs from the applied declaration")
	}
	return fingerprint, nil
}

func invalidConfigurationRequest(message string) *protocol.ConfigurationError {
	return &protocol.ConfigurationError{
		Code:    protocol.ConfigurationErrorCode("invalid_request"),
		Message: message,
	}
}
