package userspace

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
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
	"gvisor.dev/gvisor/pkg/waiter"

	proxytcp "github.com/acexy/portway/internal/proxy/tcp"
	"github.com/acexy/portway/internal/vnet/internal/flowcontrol"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

const (
	userspaceTCPNICID               = 1
	userspaceTCPPacketQueue         = 256
	userspaceTCPMaximumHandshakes   = 256
	userspaceTCPMaximumConnections  = 1024
	userspaceTCPMaximumFlows        = 65536
	userspaceTCPFlowIdle            = flowcontrol.TCPFlowIdle
	userspaceTCPDialTimeout         = 5 * time.Second
	userspaceUDPMaximumAssociations = 4096
	userspaceUDPAssociationIdle     = flowcontrol.UDPFlowIdle
)

// UserspaceTCP terminates remote-initiated TCP and UDP flows and forwards them to loopback.
type UserspaceTCP struct {
	context      context.Context
	cancel       context.CancelFunc
	stack        *stack.Stack
	link         *channel.Endpoint
	localIP      netip.Addr
	mtu          uint16
	output       func([]byte) error
	mutex        sync.Mutex
	flows        flowcontrol.Table[packetdata.Key, time.Time]
	hostFlows    flowcontrol.Table[packetdata.Key, time.Time]
	owners       map[packetdata.Key]*userspaceFlowOwner
	connections  int
	associations int
	waitGroup    sync.WaitGroup
	closeOnce    sync.Once
	closing      bool
}

// NewUserspaceTCP creates one bounded IPv4 TCP/UDP stack for a VNet endpoint.
// Output borrows the packet bytes until the callback returns.
func NewUserspaceTCP(
	parent context.Context,
	localIP netip.Addr,
	prefixLength int,
	mtu uint16,
	output func([]byte) error,
) (*UserspaceTCP, error) {
	if !localIP.Is4() || prefixLength < 0 || prefixLength > 32 || mtu < 576 || output == nil {
		return nil, errors.New("invalid VNet userspace TCP/IP configuration")
	}
	ctx, cancel := context.WithCancel(parent)
	networkStack := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	linkEndpoint := channel.New(userspaceTCPPacketQueue, uint32(mtu), "")
	if err := networkStack.CreateNIC(userspaceTCPNICID, linkEndpoint); err != nil {
		cancel()
		linkEndpoint.Close()
		networkStack.Close()
		networkStack.Wait()
		return nil, fmt.Errorf("create VNet userspace TCP/IP NIC: %s", err)
	}
	if err := networkStack.AddProtocolAddress(userspaceTCPNICID, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(localIP, prefixLength),
	}, stack.AddressProperties{}); err != nil {
		cancel()
		linkEndpoint.Close()
		networkStack.Close()
		networkStack.Wait()
		return nil, fmt.Errorf("assign VNet userspace TCP/IP address: %s", err)
	}
	networkStack.SetRouteTable([]tcpip.Route{{
		Destination: header.IPv4EmptySubnet,
		NIC:         userspaceTCPNICID,
	}})
	runtime := &UserspaceTCP{
		context: ctx, cancel: cancel, stack: networkStack, link: linkEndpoint,
		localIP: localIP, mtu: mtu, output: output,
		owners: make(map[packetdata.Key]*userspaceFlowOwner),
	}
	forwarder := tcp.NewForwarder(
		networkStack, 0, userspaceTCPMaximumHandshakes, runtime.forward,
	)
	networkStack.SetTransportProtocolHandler(tcp.ProtocolNumber, forwarder.HandlePacket)
	udpForwarder := udp.NewForwarder(networkStack, runtime.forwardUDP)
	networkStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
	runtime.waitGroup.Go(runtime.writePackets)
	runtime.waitGroup.Go(runtime.expireFlows)
	return runtime, nil
}

// ObserveHostPacket reserves reply delivery to the host before sending its first packet.
func (runtime *UserspaceTCP) ObserveHostPacket(packet []byte) bool {
	flow, err := packetdata.ParseIPv4(packet)
	return err == nil && runtime.ObserveHostFlow(flow)
}

// ObserveHostFlow records a host packet whose IPv4 flow has already been validated.
func (runtime *UserspaceTCP) ObserveHostFlow(flow packetdata.Flow) bool {
	if flow.SourceIP != runtime.localIP {
		return false
	}
	key := packetdata.MakeKey(flow)
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	if runtime.closing {
		return false
	}
	now := time.Now()
	if expires, exists := runtime.flows.Get(key); exists {
		if now.Before(expires) {
			return false
		}
		runtime.removeFlowLocked(key)
	}
	expires, exists := runtime.hostFlows.Get(key)
	if exists && !now.Before(expires) {
		runtime.hostFlows.Delete(key)
		exists = false
	}
	if !exists {
		if (flow.Protocol == packetdata.ProtocolTCP && !flow.IsTCPStart()) ||
			runtime.flows.Len()+runtime.hostFlows.Len() >= userspaceTCPMaximumFlows {
			return false
		}
	}
	runtime.updateHostFlowLocked(key, flow, now)
	return true
}

func (runtime *UserspaceTCP) updateHostFlowLocked(key packetdata.Key, flow packetdata.Flow, now time.Time) {
	if flow.IsTCPReset() {
		runtime.hostFlows.Delete(key)
		return
	}
	runtime.hostFlows.Set(key, now.Add(userspaceFlowIdle(flow.Protocol)))
}

func userspaceFlowIdle(protocol uint8) time.Duration {
	if protocol == packetdata.ProtocolUDP {
		return userspaceUDPAssociationIdle
	}
	return userspaceTCPFlowIdle
}

// Handle returns false only for a reply belonging to a registered host flow.
// Rejected input is consumed, so capacity pressure never changes delivery mode.
func (runtime *UserspaceTCP) Handle(packet []byte) bool {
	flow, err := packetdata.ParseIPv4(packet)
	if err != nil || flow.DestinationIP != runtime.localIP || len(packet) > int(runtime.mtu) {
		return true
	}
	key := packetdata.MakeKey(flow)
	runtime.mutex.Lock()
	if runtime.closing {
		runtime.mutex.Unlock()
		return true
	}
	now := time.Now()
	if expires, exists := runtime.hostFlows.Get(key); exists {
		if now.Before(expires) {
			runtime.updateHostFlowLocked(key, flow, now)
			runtime.mutex.Unlock()
			return false
		}
		runtime.hostFlows.Delete(key)
	}
	expires, owned := runtime.flows.Get(key)
	if owned && !now.Before(expires) {
		runtime.removeFlowLocked(key)
		owned = false
	}
	if !owned && (flow.Protocol == packetdata.ProtocolUDP || flow.IsTCPStart()) &&
		runtime.flows.Len()+runtime.hostFlows.Len() < userspaceTCPMaximumFlows {
		owned = true
	}
	if owned {
		if flow.IsTCPReset() {
			runtime.removeFlowLocked(key)
		} else {
			runtime.flows.Set(key, now.Add(userspaceFlowIdle(flow.Protocol)))
		}
	}
	runtime.mutex.Unlock()
	if !owned {
		return true
	}
	packetBuffer := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(packet),
	})
	runtime.link.InjectInbound(ipv4.ProtocolNumber, packetBuffer)
	packetBuffer.DecRef()
	return true
}

func incomingFlowKey(id stack.TransportEndpointID, protocol uint8) packetdata.Key {
	return packetdata.MakeKey(packetdata.Flow{
		Protocol: protocol,
		SourceIP: id.Remote.Addr(), SourcePort: id.Remote.Port(),
		DestinationIP: id.Local.Addr(), DestinationPort: id.Local.Port(),
	})
}

func (runtime *UserspaceTCP) forwardUDP(request *udp.ForwarderRequest) bool {
	key := incomingFlowKey(request.ID(), packetdata.ProtocolUDP)
	owner := runtime.ownFlow(key)
	if owner == nil {
		return false
	}
	queue := &waiter.Queue{}
	endpoint, endpointError := request.CreateEndpoint(queue)
	if endpointError != nil {
		runtime.releaseFlow(key, owner)
		return false
	}
	remote := gonet.NewUDPConn(queue, endpoint)
	port := request.ID().Local.Port()
	local, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"), Port: int(port),
	})
	if err != nil {
		_ = remote.Close()
		runtime.releaseFlow(key, owner)
		return true
	}
	go func() {
		defer runtime.releaseFlow(key, owner)
		forwardUDPAssociation(owner, remote, local, runtime.mtu)
	}()
	return true
}

// forwardUDPAssociation owns both connections until both copy loops exit.
func forwardUDPAssociation(owner *userspaceFlowOwner, remote, local net.Conn, mtu uint16) {
	maxPayload := int(mtu) - header.IPv4MinimumSize - header.UDPMinimumSize
	copyDatagrams := func(destination, source net.Conn) {
		defer owner.cancel()
		// An extra byte detects truncation even on sockets returning data and an error.
		buffer := make([]byte, maxPayload+1)
		for owner.context.Err() == nil {
			count, err := source.Read(buffer)
			if count > maxPayload {
				continue
			}
			if err != nil {
				return
			}
			if written, err := destination.Write(buffer[:count]); err != nil || written != count {
				return
			}
		}
	}
	var waitGroup sync.WaitGroup
	waitGroup.Go(func() { copyDatagrams(local, remote) })
	waitGroup.Go(func() { copyDatagrams(remote, local) })
	<-owner.context.Done()
	_ = remote.Close()
	_ = local.Close()
	waitGroup.Wait()
}

func (runtime *UserspaceTCP) forward(request *tcp.ForwarderRequest) {
	key := incomingFlowKey(request.ID(), packetdata.ProtocolTCP)
	owner := runtime.ownFlow(key)
	if owner == nil {
		request.Complete(true)
		return
	}
	defer runtime.releaseFlow(key, owner)
	dialer := net.Dialer{Timeout: userspaceTCPDialTimeout}
	local, err := dialer.DialContext(
		owner.context,
		"tcp4",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(int(request.ID().Local.Port()))),
	)
	if err != nil {
		request.Complete(true)
		return
	}
	queue := &waiter.Queue{}
	endpoint, endpointError := request.CreateEndpoint(queue)
	if endpointError != nil {
		request.Complete(true)
		_ = local.Close()
		return
	}
	request.Complete(false)
	remote := gonet.NewTCPConn(queue, endpoint)
	_, _ = proxytcp.Forward(owner.context, remote, local)
}

func (runtime *UserspaceTCP) writePackets() {
	for {
		packet := runtime.link.ReadContext(runtime.context)
		if packet == nil {
			return
		}
		view := packet.ToView()
		packet.DecRef()
		data := view.AsSlice()
		runtime.observeOutput(data)
		_ = runtime.output(data)
		view.Release()
	}
}

type userspaceFlowOwner struct {
	context context.Context
	cancel  context.CancelFunc
}

// Reserve ownership, capacity and shutdown tracking together before any I/O.
func (runtime *UserspaceTCP) ownFlow(key packetdata.Key) *userspaceFlowOwner {
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	expires, exists := runtime.flows.Get(key)
	if runtime.closing || runtime.context.Err() != nil || !exists || !time.Now().Before(expires) || runtime.owners[key] != nil {
		return nil
	}
	if key.Protocol == packetdata.ProtocolUDP {
		if runtime.associations >= userspaceUDPMaximumAssociations {
			return nil
		}
		runtime.associations++
	} else {
		if runtime.connections >= userspaceTCPMaximumConnections {
			return nil
		}
		runtime.connections++
	}
	ctx, cancel := context.WithCancel(runtime.context)
	owner := &userspaceFlowOwner{context: ctx, cancel: cancel}
	runtime.owners[key] = owner
	runtime.waitGroup.Add(1)
	return owner
}

func (runtime *UserspaceTCP) removeFlowLocked(key packetdata.Key) {
	runtime.flows.Delete(key)
	if owner := runtime.owners[key]; owner != nil {
		delete(runtime.owners, key)
		owner.cancel()
	}
}

func (runtime *UserspaceTCP) releaseFlow(key packetdata.Key, owner *userspaceFlowOwner) {
	runtime.mutex.Lock()
	if runtime.owners[key] == owner {
		runtime.removeFlowLocked(key)
	}
	if key.Protocol == packetdata.ProtocolUDP {
		runtime.associations--
	} else {
		runtime.connections--
	}
	runtime.mutex.Unlock()
	runtime.waitGroup.Done()
}

func (runtime *UserspaceTCP) observeOutput(packet []byte) {
	flow, err := packetdata.ParseIPv4(packet)
	if err != nil {
		return
	}
	key := packetdata.MakeKey(flow)
	runtime.mutex.Lock()
	now := time.Now()
	if expires, exists := runtime.flows.Get(key); exists {
		if flow.IsTCPReset() || !now.Before(expires) {
			runtime.removeFlowLocked(key)
		} else {
			runtime.flows.Set(key, now.Add(userspaceFlowIdle(flow.Protocol)))
		}
	}
	runtime.mutex.Unlock()
}

func (runtime *UserspaceTCP) expireFlowsAt(now time.Time) {
	runtime.flows.Sweep(&runtime.mutex, now, func(key packetdata.Key, expiresAt time.Time) {
		if !now.Before(expiresAt) {
			runtime.removeFlowLocked(key)
		}
	})
	runtime.hostFlows.Sweep(&runtime.mutex, now, func(key packetdata.Key, expiresAt time.Time) {
		if !now.Before(expiresAt) {
			runtime.hostFlows.Delete(key)
		}
	})
}

func (runtime *UserspaceTCP) expireFlows() {
	flowcontrol.RunSweep(runtime.context, runtime.expireFlowsAt)
}

// Close terminates the userspace stack and every forwarded connection.
func (runtime *UserspaceTCP) Close() error {
	runtime.closeOnce.Do(func() {
		runtime.mutex.Lock()
		runtime.closing = true
		clear(runtime.owners)
		runtime.flows.Clear()
		runtime.hostFlows.Clear()
		runtime.mutex.Unlock()
		runtime.cancel()
		runtime.link.Close()
		runtime.stack.Close()
		runtime.stack.Wait()
		runtime.waitGroup.Wait()
	})
	return nil
}
