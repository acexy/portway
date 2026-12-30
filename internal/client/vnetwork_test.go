package client

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/vnet"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
	"github.com/acexy/portway/internal/vnet/system"
)

func TestClientVNetPacketWritesAreSerializedPerChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()
		stream := &observedVNetStream{Conn: client}
		writer := vnet.NewPacketWriter(t.Context(), stream, system.MTU, time.Second)
		manager := &clientVNetManager{assignment: lifecycleVNetAssignment(),
			channels: []clientVNetChannel{{stream: stream, writer: writer}}}
		flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: netip.MustParseAddr("172.20.0.2"),
			SourcePort: 50000, DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 53}
		done := make(chan error, 2)
		for index := range 2 {
			go func() { done <- manager.sendPacket(flow, []byte{byte(index)}) }()
			synctest.Wait()
		}
		if stream.writes.Load() != 1 {
			t.Fatal("a second writer entered the blocked VNet channel")
		}
		for index := range 2 {
			if packet, err := vnet.ReadPacket(server, system.MTU); err != nil || !bytes.Equal(packet, []byte{byte(index)}) {
				t.Fatalf("packet %d = %v, %v", index, packet, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	})
}

func TestValidateVNetAssignment(t *testing.T) {
	valid := protocol.VNetAssignment{
		NetworkMode: "tun",
		CIDR:        "172.20.0.0/16", ClientIP: "172.20.0.2", ServerIP: "172.20.0.1",
		MTU: system.MTU, PacketChannels: 4, TransportGeneration: 1,
		PoolGeneration: 3, ConfigGeneration: 2,
		State: protocol.VNetStateEnabled,
	}
	if err := validateVNetAssignment(valid, "managed-a"); err != nil {
		t.Fatalf("validate assignment: %v", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*protocol.VNetAssignment)
	}{
		{"excessive channels", func(value *protocol.VNetAssignment) { value.PacketChannels = 9 }},
		{"excessive MTU", func(value *protocol.VNetAssignment) { value.MTU = system.MTU + 1 }},
		{"duplicate address", func(value *protocol.VNetAssignment) { value.ClientIP = value.ServerIP }},
		{"network address", func(value *protocol.VNetAssignment) { value.ClientIP = "172.20.0.0" }},
		{"broadcast address", func(value *protocol.VNetAssignment) { value.ServerIP = "172.20.255.255" }},
		{"partly public CIDR", func(value *protocol.VNetAssignment) {
			value.CIDR, value.ClientIP, value.ServerIP = "10.0.0.0/7", "10.0.0.2", "10.0.0.1"
		}},
		{"missing generation", func(value *protocol.VNetAssignment) { value.TransportGeneration = 0 }},
	} {
		invalid := valid
		test.mutate(&invalid)
		if err := validateVNetAssignment(invalid, "managed-a"); err == nil {
			t.Errorf("assignment accepted %s", test.name)
		}
	}
}

func TestVNetReplacementAssignmentPreservesCompatibleDevice(t *testing.T) {
	device := &countingVNetDevice{}
	manager := &clientVNetManager{
		clientID: "managed-a",
		writer:   control.NewWriter(&bytes.Buffer{}),
		assignment: protocol.VNetAssignment{
			NetworkMode: "tun",
			CIDR:        "172.20.0.0/16", ClientIP: "172.20.0.2", ServerIP: "172.20.0.1",
			MTU: system.MTU, PacketChannels: 1, TransportGeneration: 1,
			PoolGeneration: 1, ConfigGeneration: 1, State: protocol.VNetStateEnabled,
		},
		device: device,
	}
	replacement := manager.assignment
	replacement.PoolGeneration = 2
	replacement.ConfigGeneration = 2
	if err := manager.applyAssignment(replacement); err != nil {
		t.Fatalf("apply replacement assignment: %v", err)
	}
	if manager.device != device {
		t.Fatal("compatible replacement assignment discarded the VNet device")
	}
	if device.closeCount.Load() != 0 {
		t.Fatal("compatible replacement assignment closed the VNet device")
	}
}

func TestVNetRecoveringDeactivatePreservesDevice(t *testing.T) {
	device := &countingVNetDevice{}
	manager := &clientVNetManager{
		writer: control.NewWriter(&bytes.Buffer{}),
		assignment: protocol.VNetAssignment{
			PoolGeneration: 1, ConfigGeneration: 1,
		},
		device: device,
	}
	if err := manager.deactivate(protocol.VNetDeactivate{
		PoolGeneration: 1, ConfigGeneration: 2,
		Reason: protocol.VNetDeactivatePolicyChanged,
	}); err != nil {
		t.Fatalf("deactivate for recovery: %v", err)
	}
	if manager.device != device || device.closeCount.Load() != 0 {
		t.Fatal("recovering deactivate closed the VNet device")
	}
}

func TestVNetActivationRequiresExactGenerations(t *testing.T) {
	manager := &clientVNetManager{
		assignment: protocol.VNetAssignment{
			State: protocol.VNetStateEnabled, PoolGeneration: 8, ConfigGeneration: 5,
		},
		device: inertVNetDevice{},
	}
	if err := manager.activate(protocol.VNetActivate{PoolGeneration: 8, ConfigGeneration: 5}); err != nil {
		t.Fatalf("activate exact generation: %v", err)
	}
	if !manager.activated {
		t.Fatal("expected manager to become activated")
	}
	if err := manager.activate(protocol.VNetActivate{PoolGeneration: 8, ConfigGeneration: 5}); err == nil {
		t.Fatal("duplicate activation reset channel ownership")
	}
	if err := manager.activate(protocol.VNetActivate{PoolGeneration: 7, ConfigGeneration: 5}); err == nil {
		t.Fatal("expected stale pool generation to be rejected")
	}
}

type inertVNetDevice struct{}

func (inertVNetDevice) Name() string                    { return "test0" }
func (inertVNetDevice) ReadPacket([]byte) (int, error)  { return 0, errors.New("closed") }
func (inertVNetDevice) WritePacket([]byte) (int, error) { return 0, errors.New("closed") }
func (inertVNetDevice) Close() error                    { return nil }

type countingVNetDevice struct {
	closeCount atomic.Int32
}

type observedVNetStream struct {
	net.Conn
	writes atomic.Int32
}

func (stream *observedVNetStream) Write(packet []byte) (int, error) {
	stream.writes.Add(1)
	return stream.Conn.Write(packet)
}

func (stream *observedVNetStream) CloseWrite() error { return stream.Close() }

func (*countingVNetDevice) Name() string                    { return "test0" }
func (*countingVNetDevice) ReadPacket([]byte) (int, error)  { return 0, errors.New("closed") }
func (*countingVNetDevice) WritePacket([]byte) (int, error) { return 0, errors.New("closed") }
func (device *countingVNetDevice) Close() error {
	device.closeCount.Add(1)
	return nil
}
