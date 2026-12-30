// Package server provides the Portway server runtime.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	forwardregistry "github.com/acexy/portway/internal/forward/registry"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	proxyregistry "github.com/acexy/portway/internal/proxy/registry"
	"github.com/acexy/portway/internal/security/ipfilter"
	"github.com/acexy/portway/internal/session"
	"github.com/acexy/portway/internal/transport"
	transportfactory "github.com/acexy/portway/internal/transport/factory"
	"github.com/acexy/portway/internal/vnet/system"
)

var errConfigurationRejected = errors.New("configuration registration rejected")

type restartRequiredError struct {
	field string
}

func (reloadError restartRequiredError) Error() string {
	return fmt.Sprintf("%s changed and requires restart", reloadError.field)
}

// Service manages the server process lifecycle.
//
// It owns transport and public listeners, control sessions, configuration
// publication, and the Proxy, Forward, and VNet runtimes.
type Service struct {
	rollouts              sync.WaitGroup
	logger                *logging.Logger
	configuration         *configurationManager
	clientRegistry        *session.Registry
	proxyRegistry         *proxyregistry.Registry
	forwardRegistry       *forwardregistry.Registry
	linkBroker            *link.Broker
	transportServer       transport.Server
	authenticationStore   *authentication.Store
	authenticationBarrier sync.RWMutex
	reloadMutex           sync.Mutex
	managed               *managedCoordinator
	httpsCertificates     *httpsCertificateManager
	inboundAdmission      chan struct{}
	inboundRejections     *logging.WindowCounter
	ready                 atomic.Bool
	vnetRuntime           *serverVNetRuntime
}

// NewService creates a server service.
func NewService(logger *logging.Logger, configuration config.ServerConfig) *Service {
	if configuration.Generation == 0 {
		configuration.Generation = 1
	}
	return &Service{
		logger:         logger,
		configuration:  newConfigurationManager(configuration),
		clientRegistry: session.NewRegistryWithLimit(maxClientSessions),
		managed:        newManagedCoordinator(),
		inboundAdmission: make(
			chan struct{},
			maxUnaffiliatedInboundConnections,
		),
		inboundRejections: logging.NewWindowCounter(time.Minute),
	}
}

// Run runs the server until the parent context is canceled.
func (s *Service) Run(ctx context.Context) error {
	started := false
	defer func() {
		if started {
			s.logger.InfoWithField("server stopped", "event", "server_stopped")
		}
	}()
	configuration := s.configuration.snapshot()
	if err := config.ValidateProxyMirrorConfiguration(configuration); err != nil {
		return fmt.Errorf("validate proxy mirror configuration: %w", err)
	}

	sourceFilter, err := ipfilter.New(
		ctx,
		s.logger.WithComponent("ip_filter"),
		configuration.Security.IPDenyFile,
	)
	if err != nil {
		return err
	}
	defer sourceFilter.Close()

	authenticationSnapshot, err := config.BuildAuthenticationSnapshot(configuration)
	if err != nil {
		return fmt.Errorf("build authentication snapshot: %w", err)
	}
	s.authenticationStore = authentication.NewStore(authenticationSnapshot)

	transportServer, err := transportfactory.NewServer(
		ctx,
		configuration,
		s.authenticationStore,
		maxConcurrentConnections,
		sourceFilter,
	)
	if err != nil {
		return err
	}
	s.transportServer = transportServer
	defer transportServer.Close()
	sessionContext, cancelSessions := context.WithCancel(ctx)
	s.linkBroker = link.NewBroker(sessionContext)
	defer s.linkBroker.Close()
	s.startVNet(sessionContext, configuration)
	defer s.vnetRuntime.Close()
	s.forwardRegistry = forwardregistry.New(s.linkBroker, s.forwardPolicy, func() config.UDPConfig {
		return config.EffectiveForwardUDPConfig(s.configuration.snapshot().Forwards)
	}, s.clientRegistry.Active)
	defer s.forwardRegistry.Close()
	s.proxyRegistry = proxyregistry.NewConfigured(
		sessionContext,
		s.logger.WithComponent("proxy_registry"),
		configuration.Proxies.BindIP,
		s.linkBroker,
		configuration.Proxies.HTTP.Listeners.HTTP.ListenAddress != "",
		configuration.Proxies.HTTP.Listeners.HTTPS.ListenAddress != "",
		configuration.Proxies.HTTP.HTTPConfig,
		configuration.Proxies.UDP,
		sourceFilter,
	)
	defer s.proxyRegistry.Close()
	// Configuration publishers and stream handlers must exit before their
	// registries and VNet task groups can be retired.
	var sessions sync.WaitGroup
	defer sessions.Wait()
	listenerErrors := make(chan error, 3)
	publicAdmission := newHTTPAdmission(maxPublicHTTPConnections)
	var operationsAdmission *httpAdmission
	var servers []httpShutdown
	defer func() {
		cancelSessions()
		s.shutdownHTTP(servers)
		publicAdmission.close()
		if operationsAdmission != nil {
			operationsAdmission.close()
		}
	}()
	if err := s.proxyRegistry.ConfigureMirrorGroups(configuration.Proxies.Mirror); err != nil {
		return fmt.Errorf("configure proxy mirror groups: %w", err)
	}
	if err := s.proxyRegistry.ConfigureManagedReservations(
		configuration.ManagedClients,
	); err != nil {
		return fmt.Errorf("configure managed reservations: %w", err)
	}
	for _, scheme := range []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP, protocol.HTTPPublicSchemeHTTPS} {
		server, listener, err := s.listenPublicHTTP(sessionContext, configuration, sourceFilter, publicAdmission, scheme)
		if err != nil {
			return err
		}
		if server == nil {
			continue
		}
		sessions.Go(func() { s.serveHTTP(server, listener, listenerErrors) })
		servers = append(servers, httpShutdown{server, configuration.Proxies.HTTP.Timeouts.GracefulShutdownTimeout})
		if scheme == protocol.HTTPPublicSchemeHTTPS {
			sessions.Go(func() { s.watchHTTPSCertificate(sessionContext) })
		}
	}
	if configuration.Operations.ListenAddress != "" {
		operationsListener, listenError := (&net.ListenConfig{}).Listen(
			ctx,
			"tcp",
			configuration.Operations.ListenAddress,
		)
		if listenError != nil {
			return fmt.Errorf(
				"listen for operations requests on %q: %w",
				configuration.Operations.ListenAddress,
				listenError,
			)
		}
		operationsAdmission = newHTTPAdmission(maxOperationsConnections)
		operationsServer := &http.Server{
			Handler:        s.operationsHandler(),
			BaseContext:    httpBaseContext(sessionContext),
			ReadTimeout:    operationsIOTimeout,
			WriteTimeout:   operationsIOTimeout,
			IdleTimeout:    operationsIOTimeout,
			MaxHeaderBytes: operationsMaxHeaderBytes,
		}
		sessions.Go(func() {
			s.serveHTTP(operationsServer, operationsAdmission.wrap(operationsListener, nil), listenerErrors)
		})
		servers = append(servers, httpShutdown{operationsServer, operationsShutdownTimeout})
	}
	sessions.Go(func() { s.monitorClients(sessionContext) })
	sessions.Go(func() { s.watchConfiguration(sessionContext) })
	s.logServerStarted(configuration)
	started = true
	s.ready.Store(true)
	defer s.ready.Store(false)

	return s.acceptConnections(sessionContext, &sessions, listenerErrors)
}

func (s *Service) logServerStarted(configuration config.ServerConfig) {
	fields := map[string]any{
		"event":          "server_started",
		"listen_address": configuration.Transport.ListenAddress,
	}
	if configuration.Proxies.HTTP.Listeners.HTTP.ListenAddress != "" {
		fields["http_listen_address"] = configuration.Proxies.HTTP.Listeners.HTTP.ListenAddress
	}
	if configuration.Proxies.HTTP.Listeners.HTTPS.ListenAddress != "" {
		fields["https_listen_address"] = configuration.Proxies.HTTP.Listeners.HTTPS.ListenAddress
	}
	s.logger.InfoWithFields("server started", fields)
}

func (s *Service) startVNet(sessionContext context.Context, configuration config.ServerConfig) {
	var err error
	var vnetDevice system.Device
	if configuration.VirtualNetwork.Enabled {
		vnetDevice, err = system.PrepareNetworkContext(sessionContext, serverNetworkSpec(configuration.VirtualNetwork))
		if err != nil {
			s.logger.WithComponent("vnet").Warn("VNet device is not ready; VNet remains installation required", err)
		}
	}
	s.vnetRuntime = newServerVNetRuntime(
		sessionContext,
		s.logger.WithComponent("vnet"),
		configuration.VirtualNetwork,
		vnetDevice,
	)
	s.vnetRuntime.configurePeerCoordinator(configuration.Transport.ListenAddress)
	if configuration.VirtualNetwork.Enabled {
		if err := s.vnetRuntime.startPeerCoordinator(configuration.Transport.ListenAddress); err != nil {
			s.logger.WithComponent("vnet").Warn("VNet P2P UDP port is unavailable; relay remains active", err)
		}
	}
}

func (s *Service) acceptConnections(ctx context.Context, sessions *sync.WaitGroup, listenerErrors <-chan error) error {
	for {
		inbound, err := s.transportServer.Accept(ctx)
		if err != nil {
			select {
			case listenerError := <-listenerErrors:
				return fmt.Errorf("serve auxiliary listener: %w", listenerError)
			default:
			}
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.logger.TraceWithField(
			"client transport stream accepted",
			"remote_address",
			inbound.RemoteAddress,
		)
		releaseAdmission, admitted := s.acquireInboundAdmission()
		if !admitted {
			_ = inbound.Stream.Close()
			s.logInboundCapacityRejection(inbound.RemoteAddress)
			continue
		}

		sessions.Go(func() {
			defer releaseAdmission()
			err := s.handleAdmittedConnection(
				ctx,
				inbound,
				releaseAdmission,
			)
			if err != nil &&
				!errors.Is(err, io.EOF) &&
				!errors.Is(err, net.ErrClosed) &&
				ctx.Err() == nil {
				s.logger.WarnWithFields(
					"client connection ended",
					err,
					clientConnectionLogFields(inbound, err),
				)
			}
		})
	}
}

func (s *Service) logInboundCapacityRejection(remoteAddress string) {
	count, emit := s.inboundRejections.Record(time.Now())
	if !emit {
		return
	}
	s.logger.WithComponent("server").WarnWithFields(
		"client connection rejected at inbound capacity",
		nil,
		map[string]any{
			"event":                "inbound_connection_rejected",
			"remote_address":       remoteAddress,
			"result":               "rejected",
			"reason":               "capacity_exceeded",
			"error_code":           "inbound_capacity_exceeded",
			"rejected_connections": count,
			"capacity":             cap(s.inboundAdmission),
		},
	)
}

func (s *Service) acquireInboundAdmission() (func(), bool) {
	select {
	case s.inboundAdmission <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-s.inboundAdmission })
		}, true
	default:
		return func() {}, false
	}
}
