package userspace

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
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
	userspaceUDPMaximumPayload      = 65507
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
	flowCancels  map[packetdata.Key]*userspaceFlowOwner
	connections  chan struct{}
	associations chan struct{}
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
		flowCancels:  make(map[packetdata.Key]*userspaceFlowOwner),
		connections:  make(chan struct{}, userspaceTCPMaximumConnections),
		associations: make(chan struct{}, userspaceUDPMaximumAssociations),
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
	now := time.Now()
	defer runtime.mutex.Unlock()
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
	if err != nil || flow.DestinationIP != runtime.localIP ||
		(flow.Protocol == packetdata.ProtocolUDP && len(packet) > int(runtime.mtu)) {
		return true
	}
	key := packetdata.MakeKey(flow)
	runtime.mutex.Lock()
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

func (runtime *UserspaceTCP) forwardUDP(request *udp.ForwarderRequest) bool {
	if !runtime.beginForward() {
		return false
	}
	handedOff := false
	defer func() {
		if !handedOff {
			runtime.waitGroup.Done()
		}
	}()
	select {
	case runtime.associations <- struct{}{}:
	case <-runtime.context.Done():
		return false
	default:
		return false
	}
	queue := &waiter.Queue{}
	endpoint, endpointError := request.CreateEndpoint(queue)
	if endpointError != nil {
		<-runtime.associations
		return false
	}
	remote := gonet.NewUDPConn(queue, endpoint)
	port := request.ID().Local.Port()
	local, err := net.DialUDP("udp4", nil, &net.UDPAddr{
		IP: net.ParseIP("127.0.0.1"), Port: int(port),
	})
	if err != nil {
		_ = remote.Close()
		<-runtime.associations
		return true
	}
	handedOff = true
	go func() {
		defer runtime.waitGroup.Done()
		defer func() { <-runtime.associations }()
		forwardUDPAssociation(runtime.context, remote, local, runtime.mtu)
	}()
	return true
}

// forwardUDPAssociation owns both connections until both copy loops exit.
func forwardUDPAssociation(ctx context.Context, remote, local net.Conn, mtu uint16) {
	associationContext, cancel := context.WithCancel(ctx)
	defer cancel()
	var lastActivity atomic.Int64
	lastActivity.Store(time.Now().UnixNano())
	var waitGroup sync.WaitGroup
	copyDatagrams := func(destination, source net.Conn, maxPayload int) {
		defer waitGroup.Done()
		buffer := make([]byte, maxPayload)
		for {
			deadline := time.Unix(0, lastActivity.Load()).Add(userspaceUDPAssociationIdle)
			if err := source.SetReadDeadline(deadline); err != nil {
				cancel()
				return
			}
			count, err := source.Read(buffer)
			if err != nil {
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() &&
					time.Now().Before(time.Unix(0, lastActivity.Load()).Add(userspaceUDPAssociationIdle)) &&
					associationContext.Err() == nil {
					continue
				}
				cancel()
				return
			}
			lastActivity.Store(time.Now().UnixNano())
			if _, err := destination.Write(buffer[:count]); err != nil {
				cancel()
				return
			}
		}
	}
	waitGroup.Add(2)
	go copyDatagrams(local, remote, int(mtu)-header.IPv4MinimumSize-header.UDPMinimumSize)
	go copyDatagrams(remote, local, userspaceUDPMaximumPayload)
	<-associationContext.Done()
	_ = remote.Close()
	_ = local.Close()
	waitGroup.Wait()
}

func (runtime *UserspaceTCP) forward(request *tcp.ForwarderRequest) {
	if !runtime.beginForward() {
		request.Complete(true)
		return
	}
	defer runtime.waitGroup.Done()
	select {
	case runtime.connections <- struct{}{}:
	case <-runtime.context.Done():
		request.Complete(true)
		return
	default:
		request.Complete(true)
		return
	}
	defer func() { <-runtime.connections }()
	id := request.ID()
	port := id.Local.Port()
	key := packetdata.MakeKey(packetdata.Flow{
		Protocol: packetdata.ProtocolTCP,
		SourceIP: id.Remote.Addr(), SourcePort: id.Remote.Port(),
		DestinationIP: runtime.localIP, DestinationPort: port,
	})
	ctx, owner := runtime.ownFlow(key)
	if owner == nil {
		request.Complete(true)
		return
	}
	defer runtime.releaseFlow(key, owner)
	dialer := net.Dialer{Timeout: userspaceTCPDialTimeout}
	local, err := dialer.DialContext(
		ctx,
		"tcp4",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))),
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
	_, _ = proxytcp.Forward(ctx, remote, local)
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

type userspaceFlowOwner struct{ cancel context.CancelFunc }

func (runtime *UserspaceTCP) ownFlow(key packetdata.Key) (context.Context, *userspaceFlowOwner) {
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	expires, exists := runtime.flows.Get(key)
	if !exists || !time.Now().Before(expires) || runtime.flowCancels[key] != nil || runtime.context.Err() != nil {
		return nil, nil
	}
	ctx, cancel := context.WithCancel(runtime.context)
	owner := &userspaceFlowOwner{cancel: cancel}
	runtime.flowCancels[key] = owner
	return ctx, owner
}

func (runtime *UserspaceTCP) removeFlowLocked(key packetdata.Key) {
	runtime.flows.Delete(key)
	if owner := runtime.flowCancels[key]; owner != nil {
		delete(runtime.flowCancels, key)
		owner.cancel()
	}
}

func (runtime *UserspaceTCP) releaseFlow(key packetdata.Key, owner *userspaceFlowOwner) {
	runtime.mutex.Lock()
	if runtime.flowCancels[key] == owner {
		runtime.removeFlowLocked(key)
	}
	runtime.mutex.Unlock()
	owner.cancel()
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
		for _, owner := range runtime.flowCancels {
			owner.cancel()
		}
		clear(runtime.flowCancels)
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

// Serialize admission with shutdown before any callback allocates resources.
func (runtime *UserspaceTCP) beginForward() bool {
	runtime.mutex.Lock()
	defer runtime.mutex.Unlock()
	if runtime.closing || runtime.context.Err() != nil {
		return false
	}
	runtime.waitGroup.Add(1)
	return true
}
