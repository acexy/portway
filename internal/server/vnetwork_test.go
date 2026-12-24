package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func TestExpectedVNetPoolStop(t *testing.T) {
	for _, err := range []error{
		io.EOF,
		io.ErrClosedPipe,
		net.ErrClosed,
		context.Canceled,
		fmt.Errorf("read channel: %w", net.ErrClosed),
	} {
		if !isExpectedVNetPoolStop(err) {
			t.Fatalf("expected normal VNet pool stop for %v", err)
		}
	}
	if isExpectedVNetPoolStop(errors.New("unexpected packet failure")) {
		t.Fatal("unexpected VNet pool failure was treated as normal shutdown")
	}
}

func TestVNetOffersAreIssuedOnlyAfterClientReadiness(t *testing.T) {
	configuration := config.DefaultServer().VirtualNetwork
	configuration.Enabled = true
	configuration.PacketChannels = 1
	configuration.ServerPorts.TCP.PortRanges = []config.PortRange{{Start: 22, End: 22}}
	configuration.Nodes = []config.VNetNodeConfig{{ClientID: "managed-a", IP: "172.20.0.2"}}
	device := newBlockingVNetDevice()
	runtime := newServerVNetRuntime(context.Background(), logging.New("test"), configuration, device)
	defer runtime.Close()
	serverConnection, clientConnection := net.Pipe()
	defer clientConnection.Close()
	runtime.attach("managed-a", "session-a", transport.Generation(1), authentication.Context{
		Mode: authentication.ModeManaged, ClientID: "managed-a",
	}, control.NewWriter(serverConnection), false)

	assigned := make(chan error, 1)
	go func() { assigned <- runtime.assign("managed-a", "session-a") }()
	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil || envelope.Type != protocol.MessageVNetAssignment {
		t.Fatalf("read VNet assignment: type=%s err=%v", envelope.Type, err)
	}
	var assignment protocol.VNetAssignment
	if err := protocol.DecodePayload(envelope, &assignment); err != nil {
		t.Fatal(err)
	}
	if assignment.TransportGeneration != 1 {
		t.Fatalf("unexpected transport generation: %d", assignment.TransportGeneration)
	}
	if err := <-assigned; err != nil {
		t.Fatal(err)
	}

	activated := make(chan error, 1)
	go func() {
		activated <- runtime.activate("managed-a", "session-a", protocol.VNetStatus{
			State: protocol.VNetStateReady, PoolGeneration: assignment.PoolGeneration,
			ConfigGeneration: assignment.ConfigGeneration,
		})
	}()
	activationEnvelope, err := protocol.ReadControl(clientConnection)
	if err != nil || activationEnvelope.Type != protocol.MessageVNetActivate {
		t.Fatalf("read VNet activation: type=%s err=%v", activationEnvelope.Type, err)
	}
	offerEnvelope, err := protocol.ReadControl(clientConnection)
	if err != nil || offerEnvelope.Type != protocol.MessageOpenVNetChannel {
		t.Fatalf("read VNet offer: type=%s err=%v", offerEnvelope.Type, err)
	}
	var offer protocol.OpenVNetChannel
	if err := protocol.DecodePayload(offerEnvelope, &offer); err != nil {
		t.Fatal(err)
	}
	if time.Until(time.UnixMilli(offer.ExpiresAtUnixMS)) < 9*time.Second {
		t.Fatal("VNet offer lifetime started before client readiness")
	}
	if err := <-activated; err != nil {
		t.Fatal(err)
	}
}

func TestVNetInactiveAssignmentCannotIssueTickets(t *testing.T) {
	configuration := config.DefaultServer().VirtualNetwork
	configuration.Enabled = true
	configuration.ServerPorts.TCP.PortRanges = []config.PortRange{{Start: 22, End: 22}}
	configuration.Nodes = []config.VNetNodeConfig{{ClientID: "managed-a", IP: "172.20.0.2"}}
	runtime := newServerVNetRuntime(t.Context(), logging.New("test"), configuration, nil)
	defer runtime.Close()
	runtime.attach("managed-a", "session-a", 1, authentication.Context{}, control.NewWriter(discardConnection{}), false)
	if err := runtime.assign("managed-a", "session-a"); err != nil {
		t.Fatal(err)
	}
	runtime.mutex.Lock()
	session := runtime.sessions["managed-a"]
	// Device recovery must not retroactively turn the old assignment into Enabled.
	runtime.device = newBlockingVNetDevice()
	runtime.mutex.Unlock()
	for _, state := range []protocol.VNetState{protocol.VNetStateReady, protocol.VNetStateFailed} {
		if err := runtime.activate("managed-a", "session-a", protocol.VNetStatus{
			State: state, PoolGeneration: session.poolGeneration, ConfigGeneration: session.configGeneration,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.broker.Statistics().Pending != 0 || !runtime.poolIsCurrent("managed-a", "session-a", session.poolGeneration) {
		t.Fatal("inactive assignment issued tickets or triggered a replacement")
	}
}

func TestVNetFailedPoolReceivesFreshAssignment(t *testing.T) {
	configuration := config.DefaultServer().VirtualNetwork
	configuration.Enabled = true
	configuration.PacketChannels = 1
	configuration.ServerPorts.TCP.PortRanges = []config.PortRange{{Start: 22, End: 22}}
	configuration.Nodes = []config.VNetNodeConfig{{ClientID: "managed-a", IP: "172.20.0.2"}}
	runtime := newServerVNetRuntime(context.Background(), logging.New("test"), configuration, newBlockingVNetDevice())
	defer runtime.Close()
	serverConnection, clientConnection := net.Pipe()
	defer clientConnection.Close()
	runtime.attach("managed-a", "session-a", transport.Generation(1), authentication.Context{
		Mode: authentication.ModeManaged, ClientID: "managed-a",
	}, control.NewWriter(serverConnection), false)

	first := assignAndReadVNetAssignment(t, runtime, clientConnection)
	ready := make(chan error, 1)
	go func() {
		ready <- runtime.activate("managed-a", "session-a", protocol.VNetStatus{
			State: protocol.VNetStateReady, PoolGeneration: first.PoolGeneration,
			ConfigGeneration: first.ConfigGeneration,
		})
	}()
	for range 2 {
		if _, err := protocol.ReadControl(clientConnection); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-ready; err != nil {
		t.Fatal(err)
	}

	replaced := make(chan error, 1)
	go func() {
		replaced <- runtime.activate("managed-a", "session-a", protocol.VNetStatus{
			State: protocol.VNetStateFailed, PoolGeneration: first.PoolGeneration,
			ConfigGeneration: first.ConfigGeneration, Code: "channel_bind_failed",
		})
	}()
	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil || envelope.Type != protocol.MessageVNetAssignment {
		t.Fatalf("read replacement assignment: type=%s err=%v", envelope.Type, err)
	}
	var replacement protocol.VNetAssignment
	if err := protocol.DecodePayload(envelope, &replacement); err != nil {
		t.Fatal(err)
	}
	if replacement.PoolGeneration == first.PoolGeneration {
		t.Fatal("failed VNet pool reused its generation")
	}
	if err := <-replaced; err != nil {
		t.Fatal(err)
	}
}

func TestVNetReconcileDoesNotReplaceAssignmentWhileDeviceIsReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		configuration := config.DefaultServer().VirtualNetwork
		configuration.Enabled = true
		configuration.PacketChannels = 1
		configuration.ServerPorts.TCP.PortRanges = []config.PortRange{{Start: 80, End: 80}}
		configuration.Nodes = []config.VNetNodeConfig{{ClientID: "managed-a", IP: "172.20.0.2"}}
		runtime := newServerVNetRuntime(
			context.Background(), logging.New("test"), configuration, newBlockingVNetDevice(),
		)
		defer runtime.Close()
		serverConnection, clientConnection := net.Pipe()
		defer clientConnection.Close()
		runtime.attach("managed-a", "session-a", transport.Generation(1), authentication.Context{
			Mode: authentication.ModeManaged, ClientID: "managed-a",
		}, control.NewWriter(serverConnection), false)

		first := assignAndReadVNetAssignment(t, runtime, clientConnection)
		if err := clientConnection.SetReadDeadline(time.Now().Add(1200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := protocol.ReadControl(clientConnection); err == nil {
			t.Fatal("ready VNet device caused an unsolicited replacement assignment")
		}
		runtime.mutex.RLock()
		current := runtime.sessions["managed-a"]
		runtime.mutex.RUnlock()
		if current.poolGeneration != first.PoolGeneration {
			t.Fatal("ready VNet device replaced the current pool generation")
		}
	})
}

func assignAndReadVNetAssignment(
	t *testing.T,
	runtime *serverVNetRuntime,
	connection net.Conn,
) protocol.VNetAssignment {
	t.Helper()
	assigned := make(chan error, 1)
	go func() { assigned <- runtime.assign("managed-a", "session-a") }()
	envelope, err := protocol.ReadControl(connection)
	if err != nil || envelope.Type != protocol.MessageVNetAssignment {
		t.Fatalf("read VNet assignment: type=%s err=%v", envelope.Type, err)
	}
	var assignment protocol.VNetAssignment
	if err := protocol.DecodePayload(envelope, &assignment); err != nil {
		t.Fatal(err)
	}
	if err := <-assigned; err != nil {
		t.Fatal(err)
	}
	return assignment
}

type blockingVNetDevice struct {
	closed chan struct{}
}

func newBlockingVNetDevice() *blockingVNetDevice {
	return &blockingVNetDevice{closed: make(chan struct{})}
}

func (*blockingVNetDevice) Name() string { return "test0" }
func (device *blockingVNetDevice) ReadPacket([]byte) (int, error) {
	<-device.closed
	return 0, errors.New("closed")
}
func (*blockingVNetDevice) WritePacket(packet []byte) (int, error) { return len(packet), nil }
func (device *blockingVNetDevice) Close() error {
	select {
	case <-device.closed:
	default:
		close(device.closed)
	}
	return nil
}

func TestVNetSessionSnapshotsKeepIdentityAndWriterPaired(t *testing.T) {
	firstWriter := control.NewWriter(io.Discard)
	secondWriter := control.NewWriter(io.Discard)
	runtime := &serverVNetRuntime{sessions: map[string]serverVNetSession{
		"first":  {sessionID: "first_session", writer: firstWriter},
		"second": {sessionID: "second_session", writer: secondWriter},
	}}
	runtime.mutex.RLock()
	snapshots := runtime.sessionSnapshotsLocked()
	runtime.mutex.RUnlock()
	runtime.sessions["first"] = serverVNetSession{sessionID: "replacement", writer: secondWriter}
	if len(snapshots) != 2 {
		t.Fatalf("snapshot count = %d", len(snapshots))
	}
	for _, snapshot := range snapshots {
		expectedWriter := firstWriter
		if snapshot.clientID == "second" {
			expectedWriter = secondWriter
		}
		if snapshot.sessionID != snapshot.clientID+"_session" || snapshot.writer != expectedWriter {
			t.Fatalf("snapshot lost original session pairing: %+v", snapshot)
		}
	}
}
