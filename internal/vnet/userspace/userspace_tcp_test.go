package userspace

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func TestUserspaceTCPForwardsRemoteFlowToLoopback(t *testing.T) {
	backend, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	backendResult := make(chan error, 1)
	go func() {
		connection, acceptError := backend.AcceptTCP()
		if acceptError != nil {
			backendResult <- acceptError
			return
		}
		defer connection.Close()
		_, acceptError = io.Copy(connection, connection)
		backendResult <- acceptError
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peerStack, peerLink := newUserspaceTCPTestPeer(t, [4]byte{172, 20, 0, 2})
	defer func() {
		peerLink.Close()
		peerStack.Close()
		peerStack.Wait()
	}()
	var runtime *UserspaceTCP
	runtime, err = NewUserspaceTCP(
		ctx, netip.MustParseAddr("172.20.0.3"), 16, 1280,
		func(packet []byte) error {
			injectUserspaceTCPTestPacket(peerLink, packet)
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	go func() {
		for {
			packet := peerLink.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			data := append([]byte(nil), view.AsSlice()...)
			view.Release()
			packet.DecRef()
			runtime.Handle(data)
		}
	}()

	dialContext, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	defer dialCancel()
	serverAddress := netip.AddrFrom4([4]byte{172, 20, 0, 3})
	remote, err := gonet.DialContextTCP(dialContext, peerStack, tcpip.FullAddress{
		NIC: userspaceTCPNICID, Addr: serverAddress,
		Port: uint16(backend.Addr().(*net.TCPAddr).Port),
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Write([]byte("vnet")); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 4)
	if _, err := io.ReadFull(remote, response); err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	if string(response) != "vnet" {
		t.Fatalf("unexpected userspace TCP response %q", response)
	}
	// Expiry must close the real backend without cancelling the entire runtime.
	runtime.expireFlowsAt(time.Now().Add(userspaceTCPFlowIdle + time.Second))
	select {
	case err := <-backendResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("loopback backend did not close")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.Statistics().TCPConnections != 0 {
		t.Fatal("shutdown retained proxy capacity")
	}
}

func TestUserspaceTCPRejectsRemoteFlowWhenLoopbackPortIsClosed(t *testing.T) {
	closedPort := reserveClosedTCPPort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peerStack, peerLink := newUserspaceTCPTestPeer(t, [4]byte{172, 20, 0, 2})
	defer func() {
		peerLink.Close()
		peerStack.Close()
		peerStack.Wait()
	}()
	var runtime *UserspaceTCP
	runtime, err := NewUserspaceTCP(
		ctx, netip.MustParseAddr("172.20.0.3"), 16, 1280,
		func(packet []byte) error {
			injectUserspaceTCPTestPacket(peerLink, packet)
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	go func() {
		for {
			packet := peerLink.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			data := append([]byte(nil), view.AsSlice()...)
			view.Release()
			packet.DecRef()
			runtime.Handle(data)
		}
	}()

	dialContext, dialCancel := context.WithTimeout(ctx, 3*time.Second)
	defer dialCancel()
	startedAt := time.Now()
	remote, err := gonet.DialContextTCP(dialContext, peerStack, tcpip.FullAddress{
		NIC: userspaceTCPNICID, Addr: netip.AddrFrom4([4]byte{172, 20, 0, 3}),
		Port: closedPort,
	}, ipv4.ProtocolNumber)
	if remote != nil {
		_ = remote.Close()
	}
	if err == nil {
		t.Fatal("expected closed loopback port to reject TCP connection")
	}
	if elapsed := time.Since(startedAt); elapsed >= time.Second {
		t.Fatalf("closed loopback port rejection took %s", elapsed)
	}
}

func reserveClosedTCPPort(t *testing.T) uint16 {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func TestUserspaceTCPForwardsRemoteUDPFlowToLoopback(t *testing.T) {
	// Send an oversized backend reply before each echo. It must neither
	// fragment nor truncate, and the same association must remain usable.
	dial, proxy := userspaceUDPEcho(t, 1150, make([]byte, 2048))
	conn := dial()
	for _, size := range []int{1, 1150 - header.IPv4MinimumSize - header.UDPMinimumSize, 64} {
		payload := bytes.Repeat([]byte{byte(size)}, size)
		echoDatagram(t, conn, payload, make([]byte, len(payload)+1))
	}
	if proxy.Statistics().UDPAssociations != 1 {
		t.Fatal("expected one live UDP association")
	}
	proxy.expireFlowsAt(time.Now().Add(userspaceUDPAssociationIdle + time.Second))
	deadline := time.Now().Add(3 * time.Second)
	for proxy.Statistics().UDPAssociations != 0 {
		if time.Now().After(deadline) {
			t.Fatal("expired UDP association retained its sockets")
		}
		runtime.Gosched()
	}
	echoDatagram(t, conn, []byte("reopened"), make([]byte, 16))
}

func BenchmarkUserspaceUDPSmallDatagrams(b *testing.B) {
	const associations = 128
	dial, _ := userspaceUDPEcho(b, 1150, nil)
	conns := make([]*gonet.UDPConn, associations)
	payload := bytes.Repeat([]byte{0x5a}, 64)
	reply := make([]byte, len(payload)+1)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range conns {
		conns[i] = dial()
		echoDatagram(b, conns[i], payload, reply)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	index := 0
	for b.Loop() {
		echoDatagram(b, conns[index], payload, reply)
		index = (index + 1) % len(conns)
	}
	b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc))/associations, "live-B/assoc")
}

func echoDatagram(t testing.TB, conn *gonet.UDPConn, payload, reply []byte) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(reply)
	if err != nil || !bytes.Equal(payload, reply[:n]) {
		t.Fatalf("echoed %d of %d UDP bytes: %v", n, len(payload), err)
	}
}

func userspaceUDPEcho(t testing.TB, mtu uint16, oversized []byte) (func() *gonet.UDPConn, *UserspaceTCP) {
	t.Helper()
	backend, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		buffer := make([]byte, mtu)
		for {
			n, addr, err := backend.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			if oversized != nil {
				if _, err := backend.WriteToUDPAddrPort(oversized, addr); err != nil {
					t.Error(err)
					return
				}
			}
			if _, err := backend.WriteToUDPAddrPort(buffer[:n], addr); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		backend.Close()
		<-echoDone
	})
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	peerStack, peerLink := newUserspaceTCPTestPeer(t, [4]byte{172, 20, 0, 2})
	t.Cleanup(func() {
		peerLink.Close()
		peerStack.Close()
		peerStack.Wait()
	})
	proxy, err := NewUserspaceTCP(ctx, netip.MustParseAddr("172.20.0.3"), 16, mtu, func(packet []byte) error {
		if oversized != nil {
			if _, err := packetdata.ParseIPv4(packet); err != nil {
				t.Errorf("loopback emitted an invalid reply: %v", err)
			}
		}
		injectUserspaceTCPTestPacket(peerLink, packet)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeDone := make(chan struct{})
	go func() {
		defer close(bridgeDone)
		for {
			packet := peerLink.ReadContext(ctx)
			if packet == nil {
				return
			}
			view := packet.ToView()
			packet.DecRef()
			proxy.Handle(view.AsSlice())
			view.Release()
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-bridgeDone
		proxy.Close()
	})
	addr := tcpip.FullAddress{
		NIC: userspaceTCPNICID, Addr: netip.AddrFrom4([4]byte{172, 20, 0, 3}),
		Port: uint16(backend.LocalAddr().(*net.UDPAddr).Port),
	}
	return func() *gonet.UDPConn {
		conn, err := gonet.DialUDP(peerStack, nil, &addr, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}, proxy
}

func newUserspaceTCPTestPeer(t testing.TB, address [4]byte) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	networkStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	linkEndpoint := channel.New(userspaceTCPPacketQueue, 1280, "")
	if err := networkStack.CreateNIC(userspaceTCPNICID, linkEndpoint); err != nil {
		t.Fatalf("create peer NIC: %s", err)
	}
	if err := networkStack.AddProtocolAddress(userspaceTCPNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(netip.AddrFrom4(address), 16),
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("assign peer address: %s", err)
	}
	networkStack.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet, NIC: userspaceTCPNICID,
	}})
	return networkStack, linkEndpoint
}

func injectUserspaceTCPTestPacket(endpoint *channel.Endpoint, packet []byte) {
	packetBuffer := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})
	endpoint.InjectInbound(ipv4.ProtocolNumber, packetBuffer)
	packetBuffer.DecRef()
}
