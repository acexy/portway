package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
	"github.com/acexy/portway/internal/vnet"
	"github.com/acexy/portway/internal/vnet/system"
	"github.com/acexy/portway/internal/vnet/userspace"
)

const (
	vnetPoolTicketLifetime  = 10 * time.Second
	vnetMaximumTrackedFlows = 65536
	vnetChannelWriteTimeout = 5 * time.Second
)

type serverVNetSession struct {
	sessionID              string
	generation             transport.Generation
	authentication         authentication.Context
	writer                 *control.Writer
	peerNotifier           *vnetPeerNotifier
	poolGeneration         uint64
	configGeneration       uint64
	assignmentState        protocol.VNetState
	channelsOffered        bool
	suspended              bool
	lifecycleMutex         *sync.Mutex
	peerRegistrationSecret []byte
	peerFingerprint        string
	peerCandidates         []protocol.VNetPeerCandidate
	peerNegotiated         bool
}

func (session *serverVNetSession) retireAssignment() {
	session.poolGeneration = 0
	session.assignmentState = protocol.VNetStateDisabled
	session.channelsOffered = false
	session.peerRegistrationSecret = nil
	session.peerFingerprint = ""
	session.peerCandidates = nil
}

// serverVNetSessionSnapshot carries only the identity and writer needed by
// lock-free notification work. Mutations still revalidate the SessionID.
type serverVNetSessionSnapshot struct {
	clientID  string
	sessionID string
	writer    *control.Writer
}

// sessionSnapshotsLocked requires runtime.mutex to be held for reading or writing.
func (runtime *serverVNetRuntime) sessionSnapshotsLocked() []serverVNetSessionSnapshot {
	sessions := make([]serverVNetSessionSnapshot, 0, len(runtime.sessions))
	for clientID, session := range runtime.sessions {
		sessions = append(sessions, serverVNetSessionSnapshot{
			clientID:  clientID,
			sessionID: session.sessionID,
			writer:    session.writer,
		})
	}
	return sessions
}

type serverVNetRuntime struct {
	context           context.Context
	cancel            context.CancelFunc
	logger            *logging.Logger
	mutex             sync.RWMutex
	configuration     config.VirtualNetworkConfig
	sessions          map[string]serverVNetSession
	router            *vnet.Router
	broker            *vnet.PoolBroker
	device            system.Device
	userspaceTCP      *userspace.UserspaceTCP
	deviceWrite       sync.Mutex
	poolGeneration    atomic.Uint64
	configGeneration  atomic.Uint64
	preparingDevice   atomic.Bool
	prepareCancel     context.CancelFunc
	prepareNetwork    func(context.Context, system.NetworkSpec) (system.Device, error)
	waitGroup         sync.WaitGroup
	peerConnection    *net.UDPConn
	peerListenAddress string
	peerPairs         map[string]*serverVNetPeerPair
	peerCounts        map[string]int
	peerSequence      atomic.Uint64
}

func newServerVNetRuntime(
	parent context.Context,
	logger *logging.Logger,
	configuration config.VirtualNetworkConfig,
	device system.Device,
) *serverVNetRuntime {
	ctx, cancel := context.WithCancel(parent)
	router, err := vnet.NewRouter(configuration, vnetMaximumTrackedFlows)
	if err != nil {
		logger.Error("failed to initialize VNet router", err)
	}
	runtime := &serverVNetRuntime{
		context: ctx, cancel: cancel, logger: logger,
		configuration: configuration, sessions: make(map[string]serverVNetSession),
		router: router, broker: vnet.NewPoolBroker(), device: device,
		peerPairs:      make(map[string]*serverVNetPeerPair),
		peerCounts:     make(map[string]int),
		prepareNetwork: system.PrepareNetworkContext,
	}
	runtime.configGeneration.Store(1)
	if device != nil && router != nil {
		runtime.prepareUserspaceTCP(configuration)
		runtime.waitGroup.Go(func() { runtime.readDevice(device) })
	}
	runtime.waitGroup.Go(runtime.reconcileDevice)
	runtime.waitGroup.Go(runtime.maintainPeers)
	return runtime
}

func (runtime *serverVNetRuntime) prepareUserspaceTCP(configuration config.VirtualNetworkConfig) {
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	runtime.prepareUserspaceTCPLocked(configuration)
}

func (runtime *serverVNetRuntime) prepareUserspaceTCPLocked(configuration config.VirtualNetworkConfig) {
	if config.EffectiveVNetNetworkMode(configuration) != config.VNetNetworkModeLoopback ||
		runtime.userspaceTCP != nil {
		return
	}
	prefix, err := netip.ParsePrefix(configuration.CIDR)
	if err != nil {
		return
	}
	device := runtime.device
	userspaceTCP, err := userspace.NewUserspaceTCP(
		runtime.context,
		netip.MustParseAddr(configuration.ServerIP),
		prefix.Bits(),
		system.MTU,
		func(packet []byte) error { return runtime.routeServerPacket(device, packet, false) },
	)
	if err != nil {
		runtime.logger.Error("failed to initialize VNet userspace TCP/IP stack", err)
		return
	}
	runtime.userspaceTCP = userspaceTCP
}

func (runtime *serverVNetRuntime) attach(
	clientID string,
	sessionID string,
	generation transport.Generation,
	authenticationContext authentication.Context,
	writer *control.Writer,
	peerNegotiated bool,
) {
	previous, replaced := runtime.lockSessionChange(clientID)
	if replaced {
		runtime.removeSessionLocked(clientID)
	}
	runtime.sessions[clientID] = serverVNetSession{
		sessionID: sessionID, generation: generation,
		authentication: authenticationContext, writer: writer, peerNegotiated: peerNegotiated,
		peerNotifier: runtime.newPeerNotifier(writer),
	}
	runtime.mutex.Unlock()
	if replaced {
		if previous.peerNotifier != nil {
			previous.peerNotifier.abort()
		}
		runtime.broker.Remove(clientID, previous.sessionID)
	}
}

// lockSessionChange returns with runtime.mutex held. Wait for in-flight pool
// preparation outside the global lock before changing the session owner.
func (runtime *serverVNetRuntime) lockSessionChange(clientID string) (serverVNetSession, bool) {
	runtime.mutex.Lock()
	for {
		session, exists := runtime.sessions[clientID]
		if session.lifecycleMutex == nil {
			return session, exists
		}
		runtime.mutex.Unlock()
		session.lifecycleMutex.Lock()
		runtime.mutex.Lock()
		session.lifecycleMutex.Unlock()
		if current := runtime.sessions[clientID]; current.lifecycleMutex == session.lifecycleMutex {
			return current, true
		}
	}
}

func (runtime *serverVNetRuntime) removeSessionLocked(clientID string) {
	delete(runtime.sessions, clientID)
	if runtime.router != nil {
		runtime.router.RemoveClient(clientID)
	}
	runtime.revokePeersLocked(clientID, "session_closed")
}

// lockSession serializes generation transitions without blocking unrelated clients.
func (runtime *serverVNetRuntime) lockSession(clientID, sessionID string) func() {
	runtime.mutex.Lock()
	session, exists := runtime.sessions[clientID]
	if !exists || session.sessionID != sessionID {
		runtime.mutex.Unlock()
		return func() {}
	}
	if session.lifecycleMutex == nil {
		session.lifecycleMutex = &sync.Mutex{}
		runtime.sessions[clientID] = session
	}
	mutex := session.lifecycleMutex
	runtime.mutex.Unlock()
	mutex.Lock()
	return mutex.Unlock
}

// Serialize heartbeat transitions with pool preparation and replacement.
func (runtime *serverVNetRuntime) suspend(clientID, sessionID string, active func(string, string) bool) {
	unlock := runtime.lockSession(clientID, sessionID)
	defer unlock()
	if active(clientID, sessionID) {
		return
	}
	runtime.mutex.Lock()
	session, exists := runtime.sessions[clientID]
	if !exists || session.sessionID != sessionID || session.suspended {
		runtime.mutex.Unlock()
		return
	}
	session.suspended = true
	session.retireAssignment()
	runtime.sessions[clientID] = session
	if runtime.router != nil {
		runtime.router.RemoveClient(clientID)
	}
	runtime.revokePeersLocked(clientID, "session_closed")
	runtime.mutex.Unlock()
	runtime.broker.Remove(clientID, sessionID)
}

func (runtime *serverVNetRuntime) resume(clientID, sessionID string) error {
	unlock := runtime.lockSession(clientID, sessionID)
	defer unlock()
	runtime.mutex.Lock()
	session := runtime.sessions[clientID]
	if session.sessionID != sessionID || !session.suspended {
		runtime.mutex.Unlock()
		return nil
	}
	session.suspended = false
	runtime.sessions[clientID] = session
	runtime.mutex.Unlock()
	return runtime.assignLocked(clientID, sessionID)
}

func (runtime *serverVNetRuntime) assign(clientID string, sessionID string) error {
	unlock := runtime.lockSession(clientID, sessionID)
	defer unlock()
	return runtime.assignLocked(clientID, sessionID)
}

func (runtime *serverVNetRuntime) assignmentStateLocked() protocol.VNetState {
	if !runtime.configuration.Enabled {
		return protocol.VNetStateDisabled
	}
	if runtime.device == nil {
		return protocol.VNetStateInstallationRequired
	}
	if config.EffectiveVNetNetworkMode(runtime.configuration) == config.VNetNetworkModeLoopback && runtime.userspaceTCP == nil {
		return protocol.VNetStateFailed
	}
	return protocol.VNetStateEnabled
}

func (runtime *serverVNetRuntime) assignLocked(clientID string, sessionID string) error {
	registrationSecret := make([]byte, 32)
	if _, err := rand.Read(registrationSecret); err != nil {
		return fmt.Errorf("generate VNet peer registration ticket: %w", err)
	}
	runtime.mutex.Lock()
	current, exists := runtime.sessions[clientID]
	if !exists || current.sessionID != sessionID {
		runtime.mutex.Unlock()
		return errors.New("VNet session is no longer current")
	}
	configuration := runtime.configuration
	node, configured := config.VNetNode(configuration, clientID)
	if !configured || current.suspended {
		runtime.mutex.Unlock()
		return nil
	}
	current.retireAssignment()
	current.poolGeneration = runtime.poolGeneration.Add(1)
	current.configGeneration = runtime.configGeneration.Load()
	current.assignmentState = runtime.assignmentStateLocked()
	if current.peerNegotiated && current.assignmentState == protocol.VNetStateEnabled {
		current.peerRegistrationSecret = registrationSecret
	}
	runtime.sessions[clientID] = current
	runtime.mutex.Unlock()
	assignment := protocol.VNetAssignment{
		NetworkMode: protocol.VNetNetworkMode(config.EffectiveVNetNetworkMode(configuration)),
		CIDR:        configuration.CIDR, ClientIP: node.IP, ServerIP: configuration.ServerIP,
		MTU: system.MTU, PacketChannels: uint8(configuration.PacketChannels),
		TransportGeneration: uint64(current.generation),
		PoolGeneration:      current.poolGeneration, ConfigGeneration: current.configGeneration, State: current.assignmentState,
	}
	if len(current.peerRegistrationSecret) != 0 {
		assignment.PeerRegistrationTicket = base64.RawURLEncoding.EncodeToString(registrationSecret)
	}
	return current.writer.Write(protocol.MessageVNetAssignment, assignment)
}

func (runtime *serverVNetRuntime) activate(clientID string, sessionID string, status protocol.VNetStatus) error {
	unlock := runtime.lockSession(clientID, sessionID)
	defer unlock()
	if status.State != protocol.VNetStateReady && status.State != protocol.VNetStateFailed {
		return nil
	}
	runtime.mutex.Lock()
	session, exists := runtime.sessions[clientID]
	// Only an enabled assignment can issue tickets or trigger client-side recovery.
	// In particular, an echoed server failure must not start an assignment loop.
	if !exists || session.sessionID != sessionID || session.poolGeneration == 0 ||
		status.PoolGeneration < session.poolGeneration || session.assignmentState != protocol.VNetStateEnabled ||
		runtime.assignmentStateLocked() != protocol.VNetStateEnabled {
		runtime.mutex.Unlock()
		return nil
	}
	configuration := runtime.configuration
	configurationGeneration := session.configGeneration
	if session.poolGeneration != status.PoolGeneration || status.ConfigGeneration != configurationGeneration {
		runtime.mutex.Unlock()
		return errors.New("VNet status does not match the current assignment")
	}
	if status.State == protocol.VNetStateFailed {
		runtime.mutex.Unlock()
		if status.Code == "network_conflict" || status.Code == "userspace_stack_unavailable" {
			return nil
		}
		runtime.broker.Remove(clientID, sessionID)
		return runtime.assignLocked(clientID, sessionID)
	}
	if session.channelsOffered {
		runtime.mutex.Unlock()
		return nil
	}
	session.channelsOffered = true
	runtime.sessions[clientID] = session
	runtime.mutex.Unlock()
	node, configured := config.VNetNode(configuration, clientID)
	if !configuration.Enabled || !configured {
		runtime.resetOffered(clientID, sessionID, status.PoolGeneration)
		return errors.New("VNet readiness status targets a disabled assignment")
	}
	offers, err := runtime.broker.Prepare(vnet.PoolSpec{
		ClientID: clientID, SessionID: sessionID,
		TransportGeneration: uint64(session.generation), VirtualIP: node.IP,
		PoolGeneration: status.PoolGeneration, ChannelCount: uint8(configuration.PacketChannels),
		MTU: system.MTU, WriteTimeout: vnetChannelWriteTimeout, Authentication: session.authentication,
	}, vnetPoolTicketLifetime)
	if err != nil {
		runtime.resetOffered(clientID, sessionID, status.PoolGeneration)
		return err
	}
	if err := session.writer.Write(protocol.MessageVNetActivate, protocol.VNetActivate{
		PoolGeneration: status.PoolGeneration, ConfigGeneration: configurationGeneration,
	}); err != nil {
		runtime.broker.Remove(clientID, sessionID)
		runtime.resetOffered(clientID, sessionID, status.PoolGeneration)
		return err
	}
	for _, offer := range offers {
		if err := session.writer.Write(protocol.MessageOpenVNetChannel, offer); err != nil {
			runtime.broker.Remove(clientID, sessionID)
			runtime.resetOffered(clientID, sessionID, status.PoolGeneration)
			return err
		}
	}
	return nil
}

func (runtime *serverVNetRuntime) hasSession(clientID string) bool {
	runtime.mutex.RLock()
	defer runtime.mutex.RUnlock()
	_, exists := runtime.sessions[clientID]
	return exists
}

func (runtime *serverVNetRuntime) resetOffered(clientID string, sessionID string, generation uint64) {
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	session, exists := runtime.sessions[clientID]
	if exists && session.sessionID == sessionID && session.poolGeneration == generation {
		session.channelsOffered = false
		runtime.sessions[clientID] = session
	}
}

func (runtime *serverVNetRuntime) bind(
	ctx context.Context,
	inbound transport.Inbound,
	binding protocol.BindVNetChannel,
	releaseAdmission func(),
	guard authentication.BindingGuard,
) error {
	return runtime.broker.BindGuarded(
		ctx, inbound.Stream, binding, inbound.Authentication, guard,
		func() error {
			releaseAdmission()
			if err := protocol.WriteControl(inbound.Stream, protocol.MessageVNetBindResult, protocol.VNetBindResult{
				PoolGeneration: binding.PoolGeneration,
				ChannelIndex:   binding.ChannelIndex,
				Status:         protocol.LinkStatusAccepted,
			}); err != nil {
				return err
			}
			return inbound.Stream.SetDeadline(time.Time{})
		},
		func(pool *vnet.Pool) {
			runtime.mutex.RLock()
			session := runtime.sessions[binding.ClientID]
			current := !session.suspended && pool.MatchesSession(session.sessionID, session.poolGeneration)
			if current {
				runtime.router.ActivateClient(binding.ClientID)
			}
			runtime.mutex.RUnlock()
			if !current {
				runtime.broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
				return
			}
			runtime.waitGroup.Go(func() {
				err := pool.RunReaders(func(packet []byte) error {
					return runtime.routeClientPacket(binding.ClientID, binding.SessionID, binding.PoolGeneration, packet)
				})
				if err != nil && runtime.context.Err() == nil && !isExpectedVNetPoolStop(err) {
					runtime.logger.WarnWithFields("VNet channel pool stopped", err, map[string]any{
						"client_id": binding.ClientID, "event": "vnet_pool_stopped",
					})
				}
				unlock := runtime.lockSession(binding.ClientID, binding.SessionID)
				defer unlock()
				runtime.broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
				if runtime.context.Err() == nil && runtime.poolIsCurrent(
					binding.ClientID, binding.SessionID, binding.PoolGeneration,
				) {
					if err := runtime.assignLocked(binding.ClientID, binding.SessionID); err != nil {
						runtime.logger.WarnWithFields("failed to replace VNet channel pool", err, map[string]any{
							"client_id": binding.ClientID, "event": "vnet_pool_replace_failed",
						})
					}
				}
			})
		},
	)
}

func isExpectedVNetPoolStop(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled)
}

func (runtime *serverVNetRuntime) poolIsCurrent(clientID string, sessionID string, generation uint64) bool {
	runtime.mutex.RLock()
	defer runtime.mutex.RUnlock()
	session, exists := runtime.sessions[clientID]
	return exists && !session.suspended && session.sessionID == sessionID && session.poolGeneration == generation
}

func (runtime *serverVNetRuntime) detach(clientID string, sessionID string) {
	session, exists := runtime.lockSessionChange(clientID)
	if !exists || session.sessionID != sessionID {
		runtime.mutex.Unlock()
		return
	}
	runtime.removeSessionLocked(clientID)
	runtime.mutex.Unlock()
	// Wait outside the runtime lock so other sessions can continue routing.
	if session.peerNotifier != nil {
		session.peerNotifier.stop()
	}
	runtime.broker.Remove(clientID, sessionID)
}

func (runtime *serverVNetRuntime) Close() {
	runtime.cancel()
	runtime.mutex.Lock()
	for _, session := range runtime.sessions {
		if session.peerNotifier != nil {
			session.peerNotifier.abort()
		}
	}
	runtime.mutex.Unlock()
	runtime.stopPeerCoordinator()
	runtime.broker.Close()
	runtime.mutex.Lock()
	device := runtime.device
	runtime.device = nil
	userspaceTCP := runtime.userspaceTCP
	runtime.userspaceTCP = nil
	runtime.mutex.Unlock()
	if device != nil {
		_ = device.Close()
	}
	if userspaceTCP != nil {
		_ = userspaceTCP.Close()
	}
	runtime.waitGroup.Wait()
}

func (runtime *serverVNetRuntime) String() string {
	runtime.mutex.RLock()
	defer runtime.mutex.RUnlock()
	return fmt.Sprintf("VNet(%s)", runtime.configuration.CIDR)
}
