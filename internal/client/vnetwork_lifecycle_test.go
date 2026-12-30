package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
	"github.com/acexy/portway/internal/vnet"
	"github.com/acexy/portway/internal/vnet/system"
)

func TestVNetPeerPortConflictPreservesRelayPreparation(t *testing.T) {
	occupied, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.LocalAddr().(*net.UDPAddr).Port
	ctx, cancel := context.WithCancel(context.Background())
	prepared := make(chan struct{})
	manager := &clientVNetManager{context: ctx, cancel: cancel, clientID: "managed-a",
		logger: logging.New("test"), writer: control.NewWriter(&bytes.Buffer{}),
		serverAddress: fmt.Sprintf("127.0.0.1:%d", port-1),
		prepareNetwork: func(context.Context, system.NetworkSpec) (system.Device, error) {
			close(prepared)
			return nil, errors.New("test device is unavailable")
		},
	}
	defer manager.close()
	assignment := lifecycleVNetAssignment()
	assignment.PeerRegistrationTicket = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := manager.applyAssignment(assignment); err != nil {
		t.Fatalf("P2P conflict terminated the session: %v", err)
	}
	select {
	case <-prepared:
	case <-time.After(time.Second):
		t.Fatal("P2P conflict prevented relay device preparation")
	}
}

type pausedMigratingVNetDevice struct {
	queuedVNetDevice
	started chan struct{}
	resume  chan struct{}
}

func (device *pausedMigratingVNetDevice) MigrateNetwork(ctx context.Context, _, _ system.NetworkSpec) error {
	close(device.started)
	select {
	case <-device.resume:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestVNetDeviceReaderSurvivesPacketsDuringMigration(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	device := &pausedMigratingVNetDevice{
		queuedVNetDevice: queuedVNetDevice{packets: make(chan []byte), closed: make(chan struct{})},
		started:          make(chan struct{}), resume: make(chan struct{}),
	}
	manager := &clientVNetManager{context: ctx, cancel: cancel, clientID: "managed-a",
		assignment: lifecycleVNetAssignment(), device: device,
		logger: logging.New("test"), writer: control.NewWriter(&bytes.Buffer{})}
	defer manager.close()
	previous := manager.assignment
	manager.waitGroup.Go(func() { manager.readDevice(device, previous) })
	assignment := previous
	assignment.PoolGeneration++
	assignment.ClientIP = "172.20.0.4"
	if err := manager.applyAssignment(assignment); err != nil {
		t.Fatal(err)
	}
	<-device.started
	for index := 0; index < 2; index++ {
		select {
		case device.packets <- []byte{0x45}:
		case <-time.After(time.Second):
			t.Fatal("device reader exited during in-place migration")
		}
	}
	close(device.resume)
}

func TestWindowsVNetNetworkConflictReportsFailureAndStopsClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var status bytes.Buffer
	manager := &clientVNetManager{
		context: ctx, cancel: cancel, clientID: "managed-a", logger: logging.New("test"),
		writer: control.NewWriter(&status), failures: make(chan error, 1), exitOnConflict: true,
		prepareNetwork: func(context.Context, system.NetworkSpec) (system.Device, error) {
			return nil, fmt.Errorf("%w: VNet CIDR overlaps an existing route", system.ErrForeignResource)
		},
	}
	defer manager.close()
	if err := manager.applyAssignment(lifecycleVNetAssignment()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-manager.failures:
		if !transport.IsPermanent(err) || !errors.Is(err, system.ErrForeignResource) {
			t.Fatalf("conflict error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("network conflict did not stop the Windows client")
	}
	if !bytes.Contains(status.Bytes(), []byte("network_conflict")) {
		t.Fatalf("reported status = %q", status.String())
	}
}

func lifecycleVNetAssignment() protocol.VNetAssignment {
	return protocol.VNetAssignment{
		NetworkMode: "tun", CIDR: "172.20.0.0/16", ClientIP: "172.20.0.2", ServerIP: "172.20.0.1",
		MTU: system.MTU, PacketChannels: 1, TransportGeneration: 1,
		PoolGeneration: 1, ConfigGeneration: 1, State: protocol.VNetStateEnabled,
	}
}

func TestVNetRejectsUnnegotiatedAssignmentBeforeSetup(t *testing.T) {
	ticket := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, test := range []struct {
		mode   protocol.VNetNetworkMode
		peer   bool
		ticket string
	}{
		{protocol.VNetNetworkModeLoopback, false, ""},
		{protocol.VNetNetworkModeTUN, false, ticket},
		{protocol.VNetNetworkModeTUN, true, "invalid"},
	} {
		assignment := lifecycleVNetAssignment()
		assignment.NetworkMode, assignment.PeerRegistrationTicket = test.mode, test.ticket
		var wire bytes.Buffer
		if err := protocol.WriteControl(&wire, protocol.MessageVNetAssignment, assignment); err != nil {
			t.Fatal(err)
		}
		envelope, err := protocol.ReadControl(&wire)
		if err != nil {
			t.Fatal(err)
		}
		manager := &clientVNetManager{clientID: "managed-a", logger: logging.New("test")}
		session := &controlSession{vnet: manager, peerNegotiated: test.peer}
		if err := session.handleVNet(envelope); !errors.Is(err, transport.ErrProtocol) || manager.assignment.PoolGeneration != 0 {
			t.Errorf("mode=%s peer=%t: invalid assignment passed admission: %v", test.mode, test.peer, err)
		}
	}
}

func TestPeerStatusWriteFailureAllowsReconnect(t *testing.T) {
	local, remote := net.Pipe()
	defer local.Close()
	remote.Close()
	session := &controlSession{
		peerNegotiated: true,
		vnet:           &clientVNetManager{writer: control.NewWriter(local)},
	}
	offer := protocol.Envelope{Type: protocol.MessageVNetPeerOffer, Payload: []byte(`{"peer_client_id":"remote","peer_generation":1}`)}
	if err := session.handleVNet(offer); err == nil || transport.IsPermanent(err) {
		t.Fatalf("expected a retryable status write failure, got %v", err)
	}
	offer.Payload = []byte(`{"peer_client_id":"remote","peer_generation":0}`)
	if err := session.handleVNet(offer); !errors.Is(err, transport.ErrProtocol) {
		t.Fatalf("invalid generation did not fail the protocol: %v", err)
	}
}

func TestVNetDeviceSurvivesControlSessionRebind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service := NewService(logging.New("test"), config.ClientConfig{})
	const serverAddress = "127.0.0.1:3344"
	hello := protocol.ServerHello{
		ClientID: "managed-a", SessionID: "session-a", ManagementMode: protocol.ManagementModeManaged,
		Capabilities: []protocol.Capability{protocol.CapabilityVNetIPv4, protocol.CapabilityVNetP2PQUIC},
	}
	first := &controlSession{hello: hello, writer: control.NewWriter(&bytes.Buffer{})}
	manager := service.attachVNetManager(ctx, first, serverAddress)
	if manager == nil || !first.peerNegotiated {
		t.Fatal("initial VNet session did not negotiate direct paths")
	}
	device := &countingVNetDevice{}
	assignment := lifecycleVNetAssignment()
	manager.mutex.Lock()
	manager.assignment = assignment
	manager.device = device
	oldSession := manager.sessionContext
	manager.mutex.Unlock()

	manager.detachSession()
	if device.closeCount.Load() != 0 {
		t.Fatal("control-session detach closed the process-owned VNet device")
	}

	secondStatus := &bytes.Buffer{}
	hello.SessionID = "session-b"
	hello.Capabilities = []protocol.Capability{protocol.CapabilityVNetIPv4}
	second := &controlSession{hello: hello, writer: control.NewWriter(secondStatus)}
	if rebound := service.attachVNetManager(ctx, second, serverAddress); rebound != manager || second.peerNegotiated {
		t.Fatal("losing P2P should retire only the direct path")
	}
	prepared := atomic.Int32{}
	manager.prepareNetwork = func(context.Context, system.NetworkSpec) (system.Device, error) {
		prepared.Add(1)
		return nil, errors.New("unexpected VNet device preparation")
	}
	if err := manager.applyAssignment(assignment); err != nil {
		t.Fatal(err)
	}
	if prepared.Load() != 0 || device.closeCount.Load() != 0 {
		t.Fatal("unchanged assignment recreated the VNet device after reconnect")
	}
	if !bytes.Contains(secondStatus.Bytes(), []byte(`"state":"ready"`)) {
		t.Fatalf("rebound session status = %q", secondStatus.String())
	}

	// A restarted server can assign the old pool number to the new session.
	// The old reader may finish only after the new channels have been published.
	manager.mutex.Lock()
	manager.channels = []clientVNetChannel{{}}
	manager.mutex.Unlock()
	closed, peer := net.Pipe()
	_ = peer.Close()
	manager.readChannel(oldSession, device, assignment, &observedVNetStream{Conn: closed})
	_ = closed.Close()
	if len(manager.channels) != 1 || bytes.Contains(secondStatus.Bytes(), []byte(`"state":"failed"`)) {
		t.Fatal("a retired session reported failure or closed the replacement pool")
	}

	service.closeVNetManager()
	if device.closeCount.Load() != 1 {
		t.Fatal("client shutdown did not close the process-owned VNet device")
	}
}

func TestVNetAddressChangeClosesOldDeviceBeforeInstallation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	oldDevice := &countingVNetDevice{}
	newDevice := &queuedVNetDevice{packets: make(chan []byte), closed: make(chan struct{})}
	manager := &clientVNetManager{context: ctx, cancel: cancel, clientID: "managed-a",
		assignment: lifecycleVNetAssignment(), device: oldDevice,
		logger: logging.New("test"), writer: control.NewWriter(&bytes.Buffer{})}
	defer manager.close()
	prepared := make(chan system.NetworkSpec, 1)
	manager.prepareNetwork = func(ctx context.Context, spec system.NetworkSpec) (system.Device, error) {
		if oldDevice.closeCount.Load() != 1 {
			t.Error("old device was still held when migration started")
		}
		prepared <- spec
		return newDevice, nil
	}
	assignment := manager.assignment
	assignment.PoolGeneration++
	assignment.CIDR, assignment.ClientIP, assignment.ServerIP = "172.21.0.0/16", "172.21.0.2", "172.21.0.1"
	if err := manager.applyAssignment(assignment); err != nil {
		t.Fatal(err)
	}
	select {
	case spec := <-prepared:
		if spec.CIDR != assignment.CIDR || spec.LocalIP != assignment.ClientIP || spec.ServerIP != assignment.ServerIP {
			t.Fatal("client installation did not receive its latest assignment")
		}
	case <-time.After(time.Second):
		t.Fatal("client address change did not trigger installation")
	}
}

type migratingClientVNetDevice struct {
	countingVNetDevice
	migrations chan system.NetworkSpec
}

func (device *migratingClientVNetDevice) MigrateNetwork(
	_ context.Context,
	_ system.NetworkSpec,
	next system.NetworkSpec,
) error {
	device.migrations <- next
	return nil
}

func TestVNetAddressChangeMigratesSupportedDeviceInPlace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	device := &migratingClientVNetDevice{migrations: make(chan system.NetworkSpec, 1)}
	manager := &clientVNetManager{context: ctx, cancel: cancel, clientID: "managed-a",
		assignment: lifecycleVNetAssignment(), device: device,
		logger: logging.New("test"), writer: control.NewWriter(&bytes.Buffer{})}
	defer manager.close()
	assignment := manager.assignment
	assignment.PoolGeneration++
	assignment.CIDR, assignment.ClientIP, assignment.ServerIP = "172.21.0.0/16", "172.21.0.2", "172.21.0.1"
	if err := manager.applyAssignment(assignment); err != nil {
		t.Fatal(err)
	}
	select {
	case spec := <-device.migrations:
		if spec.CIDR != assignment.CIDR || spec.LocalIP != assignment.ClientIP {
			t.Fatalf("migration target = %+v", spec)
		}
	case <-time.After(time.Second):
		t.Fatal("client address change did not migrate the live device")
	}
	manager.mutex.Lock()
	active := manager.device
	manager.mutex.Unlock()
	if active != device || device.closeCount.Load() != 0 {
		t.Fatal("client migration replaced or closed the live device")
	}
}

func TestVNetPreparationIsAsyncAndDiscardsCancelledDevice(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	manager := &clientVNetManager{context: ctx, cancel: cancel, clientID: "managed-a", writer: control.NewWriter(&bytes.Buffer{})}
	device := &countingVNetDevice{}
	started := make(chan struct{})
	manager.prepareNetwork = func(ctx context.Context, _ system.NetworkSpec) (system.Device, error) {
		close(started)
		<-ctx.Done()
		return device, nil
	}
	returned := make(chan error, 1)
	go func() { returned <- manager.applyAssignment(lifecycleVNetAssignment()) }()
	select {
	case err := <-returned:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		cancel()
		t.Fatal("assignment blocked on system authorization")
	}
	<-started
	manager.close()
	if manager.device != nil || device.closeCount.Load() != 1 {
		t.Fatal("cancelled preparation published or leaked its device")
	}
}

type queuedVNetDevice struct {
	packets chan []byte
	closed  chan struct{}
	reads   atomic.Int32
	once    sync.Once
}

func (*queuedVNetDevice) Name() string { return "test0" }
func (device *queuedVNetDevice) ReadPacket(packet []byte) (int, error) {
	device.reads.Add(1)
	select {
	case value := <-device.packets:
		return copy(packet, value), nil
	case <-device.closed:
		return 0, net.ErrClosed
	}
}
func (*queuedVNetDevice) WritePacket(packet []byte) (int, error) { return len(packet), nil }
func (device *queuedVNetDevice) Close() error {
	device.once.Do(func() { close(device.closed) })
	return nil
}

func TestVNetDeviceReaderUsesReplacementPool(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	device := &queuedVNetDevice{packets: make(chan []byte), closed: make(chan struct{})}
	manager := &clientVNetManager{context: ctx, cancel: cancel, clientID: "managed-a",
		assignment: lifecycleVNetAssignment(), device: device, writer: control.NewWriter(&bytes.Buffer{})}
	defer manager.close()
	initial := manager.assignment
	manager.waitGroup.Go(func() { manager.readDevice(device, initial) })
	replacement := initial
	replacement.PoolGeneration++
	if err := manager.applyAssignment(replacement); err != nil {
		t.Fatal(err)
	}
	connection, peer := net.Pipe()
	defer peer.Close()
	stream := &observedVNetStream{Conn: connection}
	manager.mutex.Lock()
	manager.channels = []clientVNetChannel{{
		stream: stream,
		writer: vnet.NewPacketWriter(ctx, stream, replacement.MTU, time.Second),
	}}
	manager.mutex.Unlock()
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, 17
	binary.BigEndian.PutUint16(packet[2:4], 28)
	copy(packet[12:16], []byte{172, 20, 0, 2})
	copy(packet[16:20], []byte{172, 20, 0, 3})
	binary.BigEndian.PutUint16(packet[20:22], 50000)
	binary.BigEndian.PutUint16(packet[22:24], 53)
	binary.BigEndian.PutUint16(packet[24:26], 8)
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	for _, size := range []int{64, int(replacement.MTU) - len(packet), 8} {
		next := append(bytes.Clone(packet), bytes.Repeat([]byte{byte(size)}, size)...)
		binary.BigEndian.PutUint16(next[2:4], uint16(len(next)))
		binary.BigEndian.PutUint16(next[24:26], uint16(size+8))
		device.packets <- next
		if received, err := vnet.ReadPacket(peer, replacement.MTU); err != nil || !bytes.Equal(received, next) {
			t.Fatalf("replacement pool received %d of %d bytes: %v", len(received), len(next), err)
		}
	}
	manager.failPool(ctx, initial.PoolGeneration, vnetFailureChannelReadFailed)
	manager.mutex.Lock()
	remaining := len(manager.channels)
	manager.mutex.Unlock()
	if remaining != 1 {
		t.Fatal("old generation failure closed the new pool")
	}
}

func TestVNetPoolCleanupDetachesBeforeClosingAndPreservesDevice(t *testing.T) {
	for _, operation := range []struct {
		name string
		run  func(*clientVNetManager) error
	}{
		{name: "session detach", run: func(manager *clientVNetManager) error {
			manager.detachSession()
			return nil
		}},
		{name: "assignment replacement", run: func(manager *clientVNetManager) error {
			assignment := manager.assignment
			assignment.PoolGeneration++
			return manager.applyAssignment(assignment)
		}},
		{name: "pool failure", run: func(manager *clientVNetManager) error {
			manager.failPool(manager.context, manager.assignment.PoolGeneration, vnetFailureChannelWriteTimeout)
			return nil
		}},
		{name: "pool close", run: func(manager *clientVNetManager) error {
			manager.closePoolRuntime()
			return nil
		}},
	} {
		t.Run(operation.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			poolContext, cancelPool := context.WithCancel(ctx)
			defer cancelPool()
			device := &countingVNetDevice{}
			manager := &clientVNetManager{
				context: ctx, cancel: cancel, clientID: "managed-a",
				assignment: lifecycleVNetAssignment(), activated: true, device: device,
				writer: control.NewWriter(&bytes.Buffer{}), poolCancel: cancelPool,
			}
			connection, peer := net.Pipe()
			defer connection.Close()
			defer peer.Close()
			closeCount := 0
			stream := &cleanupVNetStream{
				observedVNetStream: observedVNetStream{Conn: connection},
				onClose: func() {
					closeCount++
					if !manager.mutex.TryLock() {
						t.Error("stream closed while holding manager mutex")
						return
					}
					defer manager.mutex.Unlock()
					if len(manager.channels) != 0 || manager.activated {
						t.Error("pool remained published while closing its stream")
					}
				},
			}
			manager.channels = []clientVNetChannel{{
				stream: stream,
				writer: vnet.NewPacketWriter(poolContext, stream, 1280, time.Second),
			}}
			for range 2 {
				if err := operation.run(manager); err != nil {
					t.Fatal(err)
				}
			}
			if closeCount != 1 || poolContext.Err() == nil {
				t.Fatal("pool cleanup did not cancel and close its stream exactly once")
			}
			if manager.device != device || device.closeCount.Load() != 0 {
				t.Fatal("pool cleanup closed the process-owned device")
			}
			manager.close()
			if device.closeCount.Load() != 1 {
				t.Fatal("manager shutdown did not release the retained device")
			}
		})
	}
}

type cleanupVNetStream struct {
	observedVNetStream
	onClose func()
}

func (stream *cleanupVNetStream) Close() error {
	stream.onClose()
	return stream.Conn.Close()
}

func TestVNetNetworkConflictReportsFailureWithoutStoppingClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var status bytes.Buffer
	manager := &clientVNetManager{
		context: ctx, cancel: cancel, clientID: "managed-a", logger: logging.New("test"),
		writer: control.NewWriter(&status), failures: make(chan error, 1),
		prepareNetwork: func(context.Context, system.NetworkSpec) (system.Device, error) {
			return nil, fmt.Errorf("%w: route conflict", system.ErrForeignResource)
		},
	}
	defer manager.close()
	assignment := lifecycleVNetAssignment()
	manager.assignment = assignment
	manager.prepareDevice(ctx, assignment)
	if !bytes.Contains(status.Bytes(), []byte("network_conflict")) ||
		bytes.Contains(status.Bytes(), []byte("device_unavailable")) {
		t.Fatalf("incorrect conflict status: %q", status.String())
	}
	select {
	case err := <-manager.failures:
		t.Fatalf("conflict stopped the client: %v", err)
	default:
	}
}

func TestWindowsVNetNotReadyPreservesControlSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var status bytes.Buffer
	manager := &clientVNetManager{
		context: ctx, cancel: cancel, clientID: "managed-a", logger: logging.New("test"),
		writer: control.NewWriter(&status), failures: make(chan error, 1), exitOnConflict: true,
		prepareNetwork: func(context.Context, system.NetworkSpec) (system.Device, error) {
			return nil, errors.Join(system.ErrNetworkNotReady, context.DeadlineExceeded)
		},
	}
	defer manager.close()
	manager.assignment = lifecycleVNetAssignment()
	manager.prepareDevice(ctx, manager.assignment)
	select {
	case err := <-manager.failures:
		t.Fatalf("readiness timeout terminated the control session: %v", err)
	default:
	}
	if !bytes.Contains(status.Bytes(), []byte("device_unavailable")) ||
		!bytes.Contains(status.Bytes(), []byte("failed")) ||
		bytes.Contains(status.Bytes(), []byte("network_conflict")) ||
		bytes.Contains(status.Bytes(), []byte("installation_required")) {
		t.Fatalf("reported status = %q", status.String())
	}
}

func TestVNetAssignmentRequestsElevationOnlyWhenEnabled(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			var status bytes.Buffer
			calls := 0
			manager := &clientVNetManager{
				context: ctx, cancel: cancel, clientID: "managed-a", logger: logging.New("test"),
				writer: control.NewWriter(&status), failures: make(chan error, 1),
				prepareNetwork: func(context.Context, system.NetworkSpec) (system.Device, error) {
					calls++
					return nil, system.ErrElevationRequired
				},
			}
			defer manager.close()
			assignment := lifecycleVNetAssignment()
			if !enabled {
				assignment.State = protocol.VNetStateDisabled
			}
			if err := manager.applyAssignment(assignment); err != nil {
				t.Fatal(err)
			}
			manager.waitGroup.Wait()
			select {
			case err := <-manager.failures:
				if !enabled || !errors.Is(err, system.ErrElevationRequired) || !transport.IsPermanent(err) {
					t.Fatalf("unexpected elevation signal: %v", err)
				}
			default:
				if enabled {
					t.Fatal("enabled assignment did not request elevation")
				}
			}
			if enabled && calls != 1 || !enabled && calls != 0 {
				t.Fatalf("unexpected preparation calls: %d", calls)
			}
		})
	}
}
func TestVNetTicketExpiryOnlyRetiresCandidate(t *testing.T) {
	for _, expired := range []bool{true, false} {
		t.Run(fmt.Sprintf("expired_on_arrival_%t", expired), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				device := &countingVNetDevice{}
				var output bytes.Buffer
				deadline := time.Now().Add(time.Second)
				if expired {
					deadline = time.Now()
				}
				opened := false
				manager := &clientVNetManager{
					context: ctx, sessionContext: ctx, clientID: "managed-a", writer: control.NewWriter(&output),
					assignment: lifecycleVNetAssignment(), device: device, activated: true,
					offers: make(map[uint8]protocol.OpenVNetChannel),
					transport: forwardTestSession{open: func(ctx context.Context) (transport.Stream, error) {
						opened = true
						if got, ok := ctx.Deadline(); !ok || !got.Equal(deadline) {
							t.Errorf("stream deadline = %v, want %v", got, deadline)
							return nil, context.DeadlineExceeded
						}
						<-ctx.Done()
						return nil, ctx.Err()
					}},
				}
				offer := protocol.OpenVNetChannel{PoolGeneration: 1, ChannelCount: 1, ExpiresAtUnixMS: deadline.UnixMilli()}
				invalid := offer
				invalid.ChannelIndex = 1
				if err := manager.offer(invalid); !errors.Is(err, transport.ErrProtocol) {
					t.Fatalf("malformed offer = %v", err)
				}
				if err := manager.offer(offer); err != nil {
					t.Fatal(err)
				}
				if expired {
					if err := manager.offer(offer); err != nil {
						t.Fatal(err)
					}
				} else if err := manager.offer(offer); !errors.Is(err, transport.ErrProtocol) {
					t.Fatalf("second use of transferred ticket = %v", err)
				}
				manager.waitGroup.Wait()
				if opened == expired || manager.activated || manager.offers != nil || time.Since(deadline) != 100*time.Millisecond {
					t.Fatalf("opened=%t, delay=%v, activated=%t", opened, time.Since(deadline), manager.activated)
				}
				envelope, err := protocol.ReadControl(&output)
				if err != nil {
					t.Fatal(err)
				}
				var status protocol.VNetStatus
				if err := protocol.DecodePayload(envelope, &status); err != nil {
					t.Fatal(err)
				}
				if envelope.Type != protocol.MessageVNetStatus || status.State != protocol.VNetStateFailed ||
					status.PoolGeneration != 1 || status.Code != "channel_bind_failed" || output.Len() != 0 ||
					manager.poolFailures != 1 || device.closeCount.Load() != 0 || ctx.Err() != nil {
					t.Fatalf("unexpected pool failure or collateral shutdown: %+v", status)
				}
				replacement := manager.assignment
				replacement.PoolGeneration++
				if err := manager.applyAssignment(replacement); err != nil {
					t.Fatal(err)
				}
				if err := manager.activate(protocol.VNetActivate{
					PoolGeneration: replacement.PoolGeneration, ConfigGeneration: replacement.ConfigGeneration,
				}); err != nil {
					t.Fatal(err)
				}
				output.Reset()
				offer.PoolGeneration++
				if err := manager.offer(offer); err != nil {
					t.Fatal(err)
				}
				if manager.bindRetryDelay != 200*time.Millisecond {
					t.Fatalf("retry delay = %v", manager.bindRetryDelay)
				}
				manager.detachSession()
				manager.waitGroup.Wait()
				if output.Len() != 0 {
					t.Fatal("detached session reported a delayed pool failure")
				}
			})
		})
	}
}
