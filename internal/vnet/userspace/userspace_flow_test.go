package userspace

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/acexy/portway/internal/vnet/internal/testpacket"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func TestUserspaceReturnsHostUDPRepliesToTUN(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.2"), 16, 1280, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	request := testpacket.IPv4(packetdata.ProtocolUDP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 53)
	reply := testpacket.IPv4(packetdata.ProtocolUDP, [4]byte{172, 20, 0, 3}, 53, [4]byte{172, 20, 0, 2}, 50000)
	if !runtime.ObserveHostPacket(request) {
		t.Fatal("host request was rejected")
	}
	oversized := append(bytes.Clone(reply), make([]byte, 1281-len(reply))...)
	binary.BigEndian.PutUint16(oversized[2:4], uint16(len(oversized)))
	binary.BigEndian.PutUint16(oversized[24:26], uint16(len(oversized)-20))
	if !runtime.Handle(oversized) {
		t.Fatal("oversized UDP reply reached TUN")
	}
	if runtime.Handle(reply) {
		t.Fatal("host UDP reply was captured by loopback")
	}
	if runtime.flows.Len() != 0 {
		t.Fatal("host reply created a loopback association")
	}
}

func TestHostTCPResetReleasesBothDirections(t *testing.T) {
	local, remote := [4]byte{172, 20, 0, 2}, [4]byte{172, 20, 0, 3}
	runtime := &UserspaceTCP{localIP: netip.AddrFrom4(local)}
	syn := testpacket.IPv4(packetdata.ProtocolTCP, local, 50000, remote, 80)
	syn[33] = 2
	reply := testpacket.IPv4(packetdata.ProtocolTCP, remote, 80, local, 50000)
	reply[33] = packetdata.TCPResetFlag
	if !runtime.ObserveHostPacket(syn) || runtime.Handle(reply) || runtime.hostFlows.Len() != 0 {
		t.Fatal("inbound reset was swallowed or retained host ownership")
	}
	if !runtime.ObserveHostPacket(syn) {
		t.Fatal("new host connection rejected")
	}
	syn[33] = packetdata.TCPResetFlag
	if !runtime.ObserveHostPacket(syn) || runtime.hostFlows.Len() != 0 || runtime.ObserveHostPacket(syn) {
		t.Fatal("outbound reset retained or recreated host ownership")
	}
}

func TestExpiredHostFlowReleasesCapacityBeforeReadmission(t *testing.T) {
	runtime := &UserspaceTCP{localIP: netip.MustParseAddr("172.20.0.2")}
	flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: runtime.localIP, SourcePort: 50000,
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 53}
	for index := range userspaceTCPMaximumFlows - 1 {
		runtime.hostFlows.Set(packetdata.Key{FirstPort: uint16(index)}, time.Now().Add(time.Hour))
	}
	key := packetdata.MakeKey(flow)
	runtime.hostFlows.Set(key, time.Now().Add(-time.Second))
	if !runtime.ObserveHostFlow(flow) || runtime.hostFlows.Len() != userspaceTCPMaximumFlows {
		t.Fatal("expired host flow occupied its own capacity slot")
	}
	flow.SourcePort++
	if runtime.ObserveHostFlow(flow) {
		t.Fatal("another flow exceeded the shared capacity")
	}
}

func TestUserspaceCapacityRejectsWithoutTUNFallback(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.2"), 16, 1280, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	runtime.mutex.Lock()
	for index := range userspaceTCPMaximumFlows {
		runtime.hostFlows.Set(packetdata.Key{FirstPort: uint16(index)}, time.Now().Add(time.Hour))
	}
	runtime.mutex.Unlock()
	for _, protocol := range []uint8{packetdata.ProtocolUDP, packetdata.ProtocolTCP} {
		packet := testpacket.IPv4(protocol, [4]byte{172, 20, 0, 3}, 50000, [4]byte{172, 20, 0, 2}, 8080)
		if !runtime.Handle(packet) {
			t.Fatal("capacity rejection fell back to TUN")
		}
	}
	if runtime.flows.Len() != 0 {
		t.Fatal("capacity rejection allocated a loopback flow")
	}
}

// scriptedDatagramConn lets the test deliver an old read timeout after opposite traffic.
type scriptedDatagramConn struct {
	reads     chan error
	writes    chan struct{}
	deadlines chan time.Time
	closed    chan struct{}
	once      sync.Once
}

func newScriptedDatagramConn() *scriptedDatagramConn {
	return &scriptedDatagramConn{make(chan error), make(chan struct{}, 4), make(chan time.Time, 4), make(chan struct{}), sync.Once{}}
}

func (connection *scriptedDatagramConn) Read(packet []byte) (int, error) {
	select {
	case err := <-connection.reads:
		if err != nil {
			return 0, err
		}
		packet[0] = 1
		return 1, nil
	case <-connection.closed:
		return 0, net.ErrClosed
	}
}

func (connection *scriptedDatagramConn) Write(packet []byte) (int, error) {
	connection.writes <- struct{}{}
	return len(packet), nil
}

func (connection *scriptedDatagramConn) Close() error {
	connection.once.Do(func() { close(connection.closed) })
	return nil
}

func (connection *scriptedDatagramConn) SetReadDeadline(deadline time.Time) error {
	connection.deadlines <- deadline
	return nil
}

func (connection *scriptedDatagramConn) SetDeadline(time.Time) error { return connection.Close() }
func (*scriptedDatagramConn) SetWriteDeadline(time.Time) error       { return nil }
func (*scriptedDatagramConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (*scriptedDatagramConn) RemoteAddr() net.Addr                   { return &net.UDPAddr{} }

func TestUDPAssociationRechecksActivityAfterOldDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	remote, local := newScriptedDatagramConn(), newScriptedDatagramConn()
	finished := make(chan struct{})
	go func() {
		forwardUDPAssociation(ctx, remote, local, 1150)
		close(finished)
	}()
	<-remote.deadlines
	<-local.deadlines
	remote.reads <- nil
	<-local.writes
	local.reads <- os.ErrDeadlineExceeded
	select {
	case <-local.deadlines:
		// The previously blocked reader must be rearmed after opposite activity.
	case <-finished:
		t.Fatal("active association was closed by an old deadline")
	case <-time.After(time.Second):
		t.Fatal("active association did not resume reading")
	}
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("association did not cancel")
	}
}

func TestUserspaceExpiryCancelsOnlyCurrentOwner(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.3"), 16, 1150, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	flow, _ := packetdata.ParseIPv4(packet)
	key := packetdata.MakeKey(flow)
	runtime.mutex.Lock()
	runtime.flows.Set(key, time.Now().Add(time.Minute))
	runtime.mutex.Unlock()
	ctx, owner := runtime.ownFlow(key)
	if owner == nil {
		t.Fatal("flow owner missing")
	}
	runtime.expireFlowsAt(time.Now().Add(2 * time.Minute))
	select {
	case <-ctx.Done():
	default:
		t.Fatal("expired flow did not cancel proxy")
	}
	runtime.mutex.Lock()
	runtime.flows.Set(key, time.Now().Add(time.Minute))
	runtime.mutex.Unlock()
	replacementContext, replacement := runtime.ownFlow(key)
	runtime.releaseFlow(key, owner)
	select {
	case <-replacementContext.Done():
		t.Fatal("old completion cancelled replacement")
	default:
	}
	runtime.releaseFlow(key, replacement)
	if len(runtime.flowCancels) != 0 || runtime.flows.Len() != 0 {
		t.Fatal("completed flow retained ownership")
	}
}

func TestUserspaceOutputRefreshesFlowAndExpiredACKCannotRevive(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.3"), 16, 1150, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	packet[33] = 0x10
	flow, _ := packetdata.ParseIPv4(packet)
	key := packetdata.MakeKey(flow)
	before := time.Now()
	runtime.mutex.Lock()
	runtime.flows.Set(key, before.Add(time.Second))
	runtime.mutex.Unlock()
	runtime.observeOutput(packet)
	runtime.mutex.Lock()
	expires, _ := runtime.flows.Get(key)
	runtime.flows.Set(key, before.Add(-time.Second))
	runtime.mutex.Unlock()
	if expires.Before(before.Add(userspaceTCPFlowIdle)) {
		t.Fatal("outgoing activity did not refresh flow")
	}
	incoming := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	incoming[33] = 0x10
	if !runtime.Handle(incoming) {
		t.Fatal("expired ACK fell back to TUN")
	}
	runtime.mutex.Lock()
	_, exists := runtime.flows.Get(key)
	runtime.mutex.Unlock()
	if exists {
		t.Fatal("expired ACK recreated flow")
	}
}

func TestUDPAssociationReadsWholeLoopbackDatagram(t *testing.T) {
	remote, receiver := net.Pipe()
	local, sender := net.Pipe()
	defer receiver.Close()
	defer sender.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardUDPAssociation(ctx, remote, local, 1150)
	}()
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.Now().Add(3 * time.Second)
	if err := sender.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0xa5}, userspaceUDPMaximumPayload)
	// net.Pipe preserves this single write when the association reads it in full.
	go func() { _, _ = sender.Write(payload) }()
	reply := make([]byte, len(payload))
	n, err := receiver.Read(reply)
	if err != nil || !bytes.Equal(reply[:n], payload) {
		t.Fatalf("forwarded %d of %d loopback bytes: %v", n, len(payload), err)
	}
}

type pausedReadDeadlineConn struct {
	net.Conn
	entered chan struct{}
	resume  chan struct{}
}

func (conn *pausedReadDeadlineConn) SetReadDeadline(deadline time.Time) error {
	close(conn.entered)
	<-conn.resume
	return conn.Conn.SetReadDeadline(deadline)
}

func TestUDPAssociationCancelDuringReadDeadline(t *testing.T) {
	remote, remotePeer := net.Pipe()
	local, localPeer := net.Pipe()
	defer remotePeer.Close()
	defer localPeer.Close()
	if err := remotePeer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	paused := &pausedReadDeadlineConn{local, make(chan struct{}), make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		forwardUDPAssociation(ctx, remote, paused, 1150)
	}()
	<-paused.entered
	cancel()
	_, err := remotePeer.Read(make([]byte, 1))
	close(paused.resume)
	if !errors.Is(err, io.EOF) {
		t.Errorf("remote peer read after cancellation = %v", err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("read deadline renewal delayed association shutdown")
	}
}

func BenchmarkUserspaceEstablishedFlow(b *testing.B) {
	runtime := &UserspaceTCP{context: b.Context(), localIP: netip.MustParseAddr("172.20.0.2")}
	expires := time.Now().Add(time.Hour)
	for i := range userspaceTCPMaximumFlows - 1 {
		key := packetdata.Key{FirstPort: uint16(i)}
		if i%2 == 0 {
			runtime.flows.Set(key, expires)
		} else {
			runtime.hostFlows.Set(key, expires)
		}
	}
	flow := packetdata.Flow{
		Protocol: packetdata.ProtocolUDP, SourceIP: runtime.localIP, SourcePort: 1234,
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 5678,
	}
	if !runtime.ObserveHostFlow(flow) {
		b.Fatal("could not register host flow")
	}
	runtime.waitGroup.Go(runtime.expireFlows)
	b.Cleanup(runtime.waitGroup.Wait)
	b.ReportAllocs()
	for b.Loop() {
		if !runtime.ObserveHostFlow(flow) {
			b.Fatal("established host flow was rejected")
		}
	}
}
