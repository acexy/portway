// Package udp implements UDP Forward endpoints, associations, and target runtime behavior.
package udp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/netretry"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

// Association owns queued datagrams for one local visitor address.
type Association struct {
	Context  context.Context
	Packets  <-chan proxyudp.QueuedDatagram
	write    func(context.Context, []byte) error
	release  func(int)
	touch    func()
	activate func()
}

// Write sends one response datagram to the association visitor.
func (association *Association) Write(ctx context.Context, payload []byte) error {
	err := association.write(ctx, payload)
	if err == nil {
		association.touch()
	}
	return err
}

// ReleaseQueue releases accounting for one dequeued visitor datagram.
func (association *Association) ReleaseQueue(size int) {
	association.release(size)
}

// Activate transitions the Association from pending to active accounting.
func (association *Association) Activate() {
	association.activate()
}

type associationRuntime struct {
	association  Association
	cancel       context.CancelFunc
	queue        *proxyudp.DatagramQueue
	activity     sync.Mutex
	lastActivity time.Time
	expired      bool
}

// Endpoint owns one client-side UDP socket and its visitor associations.
type Endpoint struct {
	context       context.Context
	cancel        context.CancelFunc
	packet        *net.UDPConn
	responses     *proxyudp.ResponseWriter
	configuration config.UDPConfig
	clientID      string
	forwardName   string
	limiter       *proxyudp.Limiter
	mutex         sync.Mutex
	associations  map[netip.AddrPort]*associationRuntime
	waitGroup     sync.WaitGroup
	closed        bool
	sweeping      bool
}

// Listen prepares one UDP Forward endpoint.
func Listen(
	ctx context.Context,
	address string,
	clientID string,
	forwardName string,
	configuration config.UDPConfig,
	limiter *proxyudp.Limiter,
) (*Endpoint, error) {
	endpointContext, cancel := context.WithCancel(ctx)
	packet, err := (&net.ListenConfig{}).ListenPacket(endpointContext, "udp", address)
	if err != nil {
		cancel()
		return nil, err
	}
	socket := packet.(*net.UDPConn)
	return &Endpoint{
		context:       endpointContext,
		cancel:        cancel,
		packet:        socket,
		responses:     proxyudp.NewResponseWriter(socket),
		configuration: configuration,
		clientID:      clientID,
		forwardName:   forwardName,
		limiter:       limiter,
		associations:  make(map[netip.AddrPort]*associationRuntime),
	}, nil
}

// Serve routes local datagrams into source-address associations.
func (endpoint *Endpoint) Serve(handler func(*Association)) error {
	var delay netretry.Backoff
	maxDatagram := endpoint.configuration.MaxDatagramSize
	buffer := make([]byte, maxDatagram+1)
	for {
		length, address, err := endpoint.packet.ReadFromUDPAddrPort(buffer)
		if length > maxDatagram {
			delay = 0
			continue
		}
		if err != nil {
			if netretry.Temporary(err) && delay.Wait(endpoint.context) {
				continue
			}
			return err
		}
		delay = 0
		if !endpoint.deliver(address, buffer[:length], handler) {
			return net.ErrClosed
		}
	}
}

// Existing associations serialize enqueue with expiry under their own lock.
// A cancelled handler retains its lease until it returns, but not its address.
func (endpoint *Endpoint) deliver(address netip.AddrPort, payload []byte, handler func(*Association)) bool {
	key := address
	endpoint.mutex.Lock()
	if current := endpoint.associations[key]; current != nil {
		endpoint.mutex.Unlock()
		if current.enqueue(payload) != packetExpired {
			return true
		}
		endpoint.mutex.Lock()
		if replacement := endpoint.associations[key]; replacement != nil && replacement != current {
			endpoint.mutex.Unlock()
			replacement.enqueue(payload)
			return true
		}
	}
	defer endpoint.mutex.Unlock()
	if endpoint.closed || endpoint.context.Err() != nil {
		return false
	}
	lease, allowed := endpoint.limiter.Acquire(
		endpoint.clientID, endpoint.forwardName, address.Addr(), time.Now(),
	)
	if !allowed {
		return true
	}
	ctx, cancel := context.WithCancel(endpoint.context)
	queue := proxyudp.NewDatagramQueue(endpoint.configuration.MaxQueuedDatagramsPerAssociation, lease)
	current := &associationRuntime{cancel: cancel, queue: queue}
	current.association = Association{
		Context: ctx,
		Packets: queue.Packets(),
		write: func(writeContext context.Context, payload []byte) error {
			return endpoint.responses.Write(writeContext, payload, address, endpoint.configuration.LinkWriteTimeout)
		},
		release:  lease.ReleaseQueue,
		activate: lease.Activate,
		touch:    current.touch,
	}
	if current.enqueue(payload) != packetAccepted {
		cancel()
		lease.Close()
		return true
	}
	endpoint.associations[key] = current
	if !endpoint.sweeping {
		endpoint.sweeping = true
		endpoint.waitGroup.Go(endpoint.sweep)
	}
	endpoint.waitGroup.Go(func() {
		handler(&current.association)
		current.activity.Lock()
		current.expired = true
		current.activity.Unlock()
		endpoint.mutex.Lock()
		if endpoint.associations[key] == current {
			delete(endpoint.associations, key)
		}
		endpoint.mutex.Unlock()
		cancel()
		lease.Close()
	})
	return true
}

type packetAdmission uint8

const (
	packetAccepted packetAdmission = iota
	packetDropped
	packetExpired
)

func (current *associationRuntime) enqueue(payload []byte) packetAdmission {
	current.activity.Lock()
	defer current.activity.Unlock()
	if current.expired || current.association.Context.Err() != nil {
		return packetExpired
	}
	if !current.queue.Enqueue(payload) {
		return packetDropped
	}
	current.lastActivity = time.Now()
	return packetAccepted
}

func (current *associationRuntime) touch() {
	current.activity.Lock()
	if !current.expired {
		current.lastActivity = time.Now()
	}
	current.activity.Unlock()
}

func (current *associationRuntime) closeIfIdle(cutoff time.Time) {
	current.activity.Lock()
	if current.expired || current.lastActivity.After(cutoff) {
		current.activity.Unlock()
		return
	}
	current.expired = true
	current.activity.Unlock()
	current.cancel()
}

func (endpoint *Endpoint) sweep() {
	interval := endpoint.configuration.AssociationIdleTimeout / 2
	if interval > time.Second {
		interval = time.Second
	}
	var candidates []*associationRuntime
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-endpoint.context.Done():
			return
		case now := <-ticker.C:
			cutoff := now.Add(-endpoint.configuration.AssociationIdleTimeout)
			endpoint.mutex.Lock()
			if len(endpoint.associations) == 0 {
				endpoint.sweeping = false
				endpoint.mutex.Unlock()
				return
			}
			for _, association := range endpoint.associations {
				candidates = append(candidates, association)
			}
			endpoint.mutex.Unlock()
			for _, current := range candidates {
				current.closeIfIdle(cutoff)
			}
			clear(candidates)
			candidates = candidates[:0]
		}
	}
}

// Close releases the socket and cancels every association.
func (endpoint *Endpoint) Close() error {
	endpoint.mutex.Lock()
	if endpoint.closed {
		endpoint.mutex.Unlock()
		return nil
	}
	endpoint.closed = true
	endpoint.cancel()
	endpoint.mutex.Unlock()
	err := endpoint.packet.Close()
	endpoint.waitGroup.Wait()
	return err
}

// Addr returns the bound client-side address.
func (endpoint *Endpoint) Addr() net.Addr {
	return endpoint.packet.LocalAddr()
}

// ForwardClient exchanges association datagrams with one authenticated stream.
func ForwardClient(
	ctx context.Context,
	stream net.Conn,
	packets <-chan proxyudp.QueuedDatagram,
	releaseQueue func(int),
	writeResponse func(context.Context, []byte) error,
	maxDatagram int,
	writeTimeout time.Duration,
) error {
	forwardContext, cancel := context.WithCancel(ctx)
	defer cancel()
	stopStream := context.AfterFunc(forwardContext, func() { stream.Close() })
	defer stopStream()
	results := make(chan error, 2)
	go func() {
		reader := proxyudp.NewDatagramReader(stream, maxDatagram)
		for {
			payload, err := reader.Read()
			if err == nil {
				err = writeResponse(forwardContext, payload)
			}
			if err != nil {
				results <- err
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case packet, open := <-packets:
				if !open {
					results <- io.EOF
					return
				}
				releaseQueue(len(packet.Payload()))
				if err := stream.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
					results <- err
					return
				}
				if err := packet.Write(stream, maxDatagram); err != nil {
					results <- err
					return
				}
			case <-forwardContext.Done():
				results <- forwardContext.Err()
				return
			}
		}
	}()
	err := <-results
	cancel()
	_ = stream.Close()
	<-results
	return err
}

// TargetHandlerFactory connects an authenticated stream to one UDP target.
func TargetHandlerFactory(
	address string,
	dialTimeout time.Duration,
	configuration config.UDPConfig,
	authorize func() bool,
) link.StreamHandlerFactory {
	return func(ctx context.Context) (link.StreamHandler, func(), error) {
		if !authorize() {
			return nil, nil, errors.New("Forward target is no longer allowed")
		}
		dialContext, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		target, err := (&net.Dialer{}).DialContext(dialContext, "udp", address)
		if err != nil {
			return nil, nil, err
		}
		return func(ctx context.Context, _ string, stream net.Conn) error {
			return proxyudp.ForwardWithIdleTimeout(ctx, stream, target, configuration.MaxDatagramSize,
				configuration.LinkWriteTimeout, configuration.AssociationIdleTimeout)
		}, func() { target.Close() }, nil
	}
}
