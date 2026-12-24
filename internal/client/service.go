// Package client provides the Portway client runtime.
package client

import (
	"errors"
	"fmt"
	"sync"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

type remoteSessionError struct {
	code      protocol.SessionErrorCode
	message   string
	retryable bool
}

type configurationRegistrationError struct {
	code         protocol.ConfigurationErrorCode
	resourceKind protocol.ConfigurationResourceKind
	resourceName string
	message      string
	retryable    bool
}

type reconnectPhase string

const (
	reconnectPhaseRegistration reconnectPhase = "registration"
	reconnectPhaseRecovery     reconnectPhase = "session_recovery"
)

var errManagedLocalDeclarations = errors.New(
	"managed clients cannot configure local proxies or forwards",
)

var errLocalDeclarationsRequired = errors.New(
	"shared and governed clients require at least one local proxy or forward",
)

func (registrationError *configurationRegistrationError) Error() string {
	return fmt.Sprintf(
		"configuration registration rejected: kind=%q resource=%q code=%s message=%s",
		registrationError.resourceKind,
		registrationError.resourceName,
		registrationError.code,
		registrationError.message,
	)
}

func (sessionError *remoteSessionError) Error() string {
	return fmt.Sprintf("server rejected control session: %s: %s", sessionError.code, sessionError.message)
}

// Service manages the client process lifecycle.
//
// It owns control-session recovery, Proxy and Forward runtimes, and VNet resources.
type Service struct {
	logger          *logging.Logger
	configuration   config.ClientConfig
	transport       transport.Client
	identification  protocol.ClientIdentification
	vnetMutex       sync.Mutex
	vnetManager     *clientVNetManager
	vnetPeerRuntime clientVNetPeerRuntime
}

// NewService creates a client service.
func NewService(logger *logging.Logger, configuration config.ClientConfig) *Service {
	configuration.Proxies = append([]config.ProxyConfig(nil), configuration.Proxies...)
	configuration.Forwards = append([]config.ForwardConfig(nil), configuration.Forwards...)
	return &Service{
		logger:        logger.WithField("client_id", configuration.Authentication.ClientID),
		configuration: configuration,
	}
}
