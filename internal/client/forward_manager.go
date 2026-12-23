package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/acexy/golang-toolkit/util/coll"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	forwardtcp "github.com/acexy/portway/internal/forward/tcp"
	forwardudp "github.com/acexy/portway/internal/forward/udp"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/netretry"
	"github.com/acexy/portway/internal/protocol"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
	"github.com/acexy/portway/internal/transport"
)

type forwardState uint8

const (
	forwardDisabled forwardState = iota
	forwardPending
	forwardBound
	forwardServing
	forwardRecovering
)

type forwardRuntime struct {
	context       context.Context
	configuration config.ForwardConfig
	bindingID     string
	state         forwardState
	udpConfig     config.UDPConfig
	tcp           *forwardtcp.Listener
	udp           *forwardudp.Endpoint
	cancel        context.CancelFunc
}

type forwardManager struct {
	context     context.Context
	cancel      context.CancelFunc
	logger      *logging.Logger
	clientID    string
	sessionID   string
	writer      *control.Writer
	transport   transport.ClientSession
	mutex       sync.Mutex
	runtimes    map[string]*forwardRuntime
	offers      map[string]*forwardOfferRequest
	links       map[string]*forwardLink
	tcpCapacity forwardCapacity
	waitGroup   sync.WaitGroup
	udpConfig   config.UDPConfig
	udpLimiter  *proxyudp.Limiter
	started     bool
}

func newForwardManager(
	parent context.Context,
	logger *logging.Logger,
	clientID string,
	sessionID string,
	writer *control.Writer,
	transportSession transport.ClientSession,
	configurations []config.ForwardConfig,
) *forwardManager {
	ctx, cancel := context.WithCancel(parent)
	manager := &forwardManager{
		context:   ctx,
		cancel:    cancel,
		logger:    logger.WithComponent("forward"),
		clientID:  clientID,
		sessionID: sessionID,
		writer:    writer,
		transport: transportSession,
		runtimes:  make(map[string]*forwardRuntime),
		offers:    make(map[string]*forwardOfferRequest),
		links:     make(map[string]*forwardLink),
	}
	for _, configuration := range configurations {
		runtimeContext, runtimeCancel := context.WithCancel(ctx)
		runtime := &forwardRuntime{
			context:       runtimeContext,
			configuration: configuration,
			cancel:        runtimeCancel,
		}
		manager.runtimes[configuration.Name] = runtime
	}
	return manager
}

func (manager *forwardManager) applyBindings(results []protocol.ForwardResult) error {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if len(results) != len(manager.runtimes) {
		return errors.New("Forward binding result count does not match local configuration")
	}
	seen := make(map[string]bool, len(results))
	bindingIDs := make(map[string]bool, len(results))
	var limits *protocol.ForwardUDPConfig
	for _, result := range results {
		runtime := manager.runtimes[result.Name]
		if seen[result.Name] || runtime == nil || runtime.configuration.Type != result.Type ||
			result.BindingID == "" || bindingIDs[result.BindingID] {
			return errors.New("Forward binding result does not match local configuration")
		}
		seen[result.Name] = true
		bindingIDs[result.BindingID] = true
		if err := validateForwardUDP(result.Type, result.UDP); err != nil {
			return err
		}
		if result.UDP != nil {
			if limits != nil && *limits != *result.UDP {
				return errors.New("inconsistent UDP Forward runtime limits")
			}
			limits = result.UDP
		}
	}
	for _, result := range results {
		runtime := manager.runtimes[result.Name]
		if result.Type == protocol.ForwardTypeUDP {
			manager.applyUDPConfig(runtime, config.ForwardUDPConfigFromProtocol(*result.UDP))
		}
		runtime.bindingID = result.BindingID
		runtime.state = forwardDisabled
		if result.Active {
			runtime.state = forwardPending
		}
	}
	return nil
}

func (manager *forwardManager) start() error {
	if err := manager.bind(); err != nil {
		return err
	}
	manager.serve()
	return nil
}

func (manager *forwardManager) bind() error {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	for _, runtime := range manager.runtimes {
		if runtime.state == forwardPending {
			if err := manager.prepareRuntime(runtime); err != nil {
				return err
			}
		} else {
			manager.logger.InfoWithFields("Forward disabled by server policy", map[string]any{
				"event": "forward_disabled", "forward_name": runtime.configuration.Name,
			})
		}
	}
	return nil
}

// Managed listeners stay bound but idle until the server commits the bindings.
func (manager *forwardManager) serve() {
	manager.mutex.Lock()
	defer manager.mutex.Unlock()
	if manager.started {
		return
	}
	manager.started = true
	for _, runtime := range manager.runtimes {
		if runtime.state == forwardBound {
			manager.serveRuntime(runtime)
		}
	}
}

func (manager *forwardManager) prepareRuntime(runtime *forwardRuntime) error {
	address := net.JoinHostPort(runtime.configuration.Listen.IP, fmt.Sprint(runtime.configuration.Listen.Port))
	if runtime.configuration.Type == protocol.ForwardTypeTCP {
		listener, err := forwardtcp.Listen(runtime.context, address)
		if err != nil {
			return fmt.Errorf("prepare TCP Forward %q: %w", runtime.configuration.Name, err)
		}
		runtime.tcp = listener
		runtime.state = forwardBound
		return nil
	}
	packet, err := forwardudp.Listen(
		runtime.context, address, manager.clientID, runtime.configuration.Name, runtime.udpConfig,
		manager.udpLimiter,
	)
	if err != nil {
		return fmt.Errorf("prepare UDP Forward %q: %w", runtime.configuration.Name, err)
	}
	runtime.udp = packet
	runtime.state = forwardBound
	return nil
}

func (manager *forwardManager) serveRuntime(runtime *forwardRuntime) {
	runtime.state = forwardServing
	snapshot := *runtime
	manager.waitGroup.Go(func() {
		var delay netretry.Backoff
		for {
			err := manager.listenForward(snapshot)
			if snapshot.context.Err() != nil {
				return
			}
			manager.logger.WithFields(map[string]any{
				"event": "forward_listener_failed", "forward_name": snapshot.configuration.Name,
			}).Error("Forward listener failed, retrying", err)

			manager.mutex.Lock()
			if runtime.context != snapshot.context || snapshot.context.Err() != nil {
				manager.mutex.Unlock()
				return
			}
			runtime.state = forwardRecovering
			runtime.tcp, runtime.udp = nil, nil
			manager.mutex.Unlock()
			snapshot.closeListeners()

			for {
				if !delay.Wait(snapshot.context) {
					return
				}
				manager.mutex.Lock()
				if runtime.context != snapshot.context || snapshot.context.Err() != nil {
					manager.mutex.Unlock()
					return
				}
				err = manager.prepareRuntime(runtime)
				if err == nil {
					runtime.state = forwardServing
					snapshot = *runtime
				}
				manager.mutex.Unlock()
				if err == nil {
					break
				}
			}
			manager.logger.InfoWithField("Forward listener restored", "forward_name", snapshot.configuration.Name)
		}
	})
}

func (manager *forwardManager) listenForward(runtime forwardRuntime) error {
	if runtime.tcp == nil {
		return runtime.udp.Serve(func(association *forwardudp.Association) {
			manager.serveUDPAssociation(&runtime, association)
		})
	}
	return runtime.tcp.Serve(func(visitor net.Conn) {
		lease := manager.tcpCapacity.acquire(runtime.configuration.Name)
		if lease == nil {
			visitor.Close()
			return
		}
		manager.waitGroup.Go(func() {
			defer lease.close()
			manager.serveTCP(&runtime, visitor, lease)
		})
	})
}

func (runtime *forwardRuntime) closeListeners() {
	if runtime.tcp != nil {
		runtime.tcp.Close()
	}
	if runtime.udp != nil {
		runtime.udp.Close()
	}
}

func (manager *forwardManager) revoke(revocation protocol.ForwardBindingRevoked) {
	manager.mutex.Lock()
	runtime := manager.runtimes[revocation.Name]
	matched := runtime != nil && runtime.configuration.Type == revocation.Type &&
		revocation.BindingID != "" && runtime.bindingID == revocation.BindingID
	var retired forwardRuntime
	if matched {
		retired = *runtime
		runtime.cancel()
		runtime.state = forwardDisabled
		runtime.bindingID = ""
		runtime.tcp, runtime.udp = nil, nil
	}
	manager.mutex.Unlock()
	if matched {
		retired.closeListeners()
		manager.logger.InfoWithFields("Forward disabled by server policy", map[string]any{
			"event": "forward_disabled", "forward_name": revocation.Name,
			"generation": revocation.Generation, "reason": revocation.Reason,
		})
	}
}

func (manager *forwardManager) activate(activation protocol.ForwardBindingActivated) error {
	manager.mutex.Lock()
	runtime := manager.runtimes[activation.Name]
	if runtime == nil || runtime.configuration.Type != activation.Type || activation.BindingID == "" {
		manager.mutex.Unlock()
		return errors.New("Forward activation does not match local configuration")
	}
	if err := validateForwardUDP(activation.Type, activation.UDP); err != nil {
		manager.mutex.Unlock()
		return err
	}
	if runtime.bindingID != "" && runtime.bindingID != activation.BindingID {
		manager.mutex.Unlock()
		return errors.New("Forward activation does not match the registered binding")
	}
	if runtime.state != forwardDisabled {
		if activation.UDP != nil && runtime.udpConfig != config.ForwardUDPConfigFromProtocol(*activation.UDP) {
			manager.mutex.Unlock()
			return errors.New("UDP Forward limits changed without revocation")
		}
		manager.mutex.Unlock()
		return nil
	}
	if activation.Type == protocol.ForwardTypeUDP {
		manager.applyUDPConfig(runtime, config.ForwardUDPConfigFromProtocol(*activation.UDP))
	}
	runtime.cancel()
	runtime.context, runtime.cancel = context.WithCancel(manager.context)
	runtime.bindingID = activation.BindingID
	if err := manager.prepareRuntime(runtime); err != nil {
		runtime.cancel()
		runtime.bindingID = ""
		manager.mutex.Unlock()
		return err
	}
	if manager.started {
		manager.serveRuntime(runtime)
	}
	manager.mutex.Unlock()
	manager.logger.InfoWithFields("Forward enabled by server policy", map[string]any{
		"event": "forward_enabled", "forward_name": activation.Name,
		"generation": activation.Generation,
	})
	return nil
}

func validateForwardUDP(kind protocol.ForwardType, limits *protocol.ForwardUDPConfig) error {
	if kind != protocol.ForwardTypeUDP {
		if limits != nil {
			return errors.New("TCP Forward binding contains UDP limits")
		}
		return nil
	}
	if limits == nil {
		return errors.New("UDP Forward binding is missing runtime limits")
	}
	if err := config.ValidateUDPConfig(config.ForwardUDPConfigFromProtocol(*limits)); err != nil {
		return fmt.Errorf("invalid UDP Forward runtime limits: %w", err)
	}
	return nil
}

func (manager *forwardManager) applyUDPConfig(
	runtime *forwardRuntime,
	configuration config.UDPConfig,
) {
	if manager.udpLimiter == nil {
		manager.udpLimiter = proxyudp.NewLimiter(configuration)
	} else if manager.udpConfig != configuration {
		manager.udpLimiter.UpdateConfiguration(configuration)
	}
	manager.udpConfig = configuration
	runtime.udpConfig = configuration
}

func (manager *forwardManager) close() {
	manager.cancel()
	manager.mutex.Lock()
	runtimes := coll.MapValues(manager.runtimes)
	for _, link := range manager.links {
		link.cancel()
	}
	manager.mutex.Unlock()
	for _, runtime := range runtimes {
		runtime.cancel()
		runtime.closeListeners()
	}
	manager.waitGroup.Wait()
}
