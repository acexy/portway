package udp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/netretry"
	"github.com/acexy/portway/internal/security/ipfilter"
)

const summaryInterval = time.Minute

// DatagramHandler borrows one validated datagram until the call returns.
// A handler retaining the payload must copy it after reserving capacity.
type DatagramHandler func(netip.AddrPort, []byte)

// Endpoint owns one public UDP socket and its read loop.
type Endpoint struct {
	context            context.Context
	cancel             context.CancelFunc
	logger             *logging.Logger
	connection         *net.UDPConn
	responses          *ResponseWriter
	responder          atomic.Pointer[Binding]
	filter             *ipfilter.Filter
	maxSize            int
	mutex              sync.RWMutex
	handler            DatagramHandler
	closeOnce          sync.Once
	startOnce          sync.Once
	waitGroup          sync.WaitGroup
	receivedDatagrams  atomic.Uint64
	deniedDatagrams    atomic.Uint64
	oversizedDatagrams atomic.Uint64
	traffic            trafficCounters
}

// Listen creates a UDP endpoint without starting its read loop.
func Listen(
	ctx context.Context,
	logger *logging.Logger,
	address string,
	filter *ipfilter.Filter,
	maxSize int,
) (*Endpoint, error) {
	listenAddress, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return nil, err
	}
	connection, err := net.ListenUDP("udp", listenAddress)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	return &Endpoint{
		cancel:     cancel,
		responses:  NewResponseWriter(connection),
		context:    ctx,
		logger:     logger,
		connection: connection,
		filter:     filter,
		maxSize:    maxSize,
	}, nil
}

// SetHandler atomically changes the owner of newly received datagrams.
func (endpoint *Endpoint) SetHandler(handler DatagramHandler) {
	endpoint.mutex.Lock()
	endpoint.handler = handler
	endpoint.mutex.Unlock()
}

// Start starts the socket read loop once.
func (endpoint *Endpoint) Start(onFailure func()) {
	endpoint.startOnce.Do(func() {
		endpoint.waitGroup.Go(func() { endpoint.readLoop(onFailure) })
		endpoint.waitGroup.Go(endpoint.summaryLoop)
	})
}

func (endpoint *Endpoint) readLoop(onFailure func()) {
	var delay netretry.Backoff
	buffer := make([]byte, endpoint.maxSize+1)
	for {
		length, source, err := endpoint.connection.ReadFromUDPAddrPort(buffer)
		// Some systems return both a truncated datagram and a socket error.
		if length > endpoint.maxSize {
			delay = 0
			endpoint.receivedDatagrams.Add(1)
			endpoint.oversizedDatagrams.Add(1)
			continue
		}
		if err != nil {
			if netretry.Temporary(err) && delay.Wait(endpoint.context) {
				continue
			}
			if endpoint.context.Err() != nil {
				return
			}
			endpoint.stop()
			endpoint.logger.Error("UDP proxy socket read failed", err)
			onFailure()
			return
		}
		delay = 0
		endpoint.receivedDatagrams.Add(1)
		if endpoint.filter != nil && endpoint.filter.DeniedFor(source.Addr(), "udp_proxy") {
			endpoint.deniedDatagrams.Add(1)
			continue
		}
		endpoint.mutex.RLock()
		handler := endpoint.handler
		endpoint.mutex.RUnlock()
		if handler == nil {
			continue
		}
		handler(source, buffer[:length])
	}
}

func (endpoint *Endpoint) summaryLoop() {
	ticker := time.NewTicker(summaryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-endpoint.context.Done():
			return
		case <-ticker.C:
			received := endpoint.receivedDatagrams.Swap(0)
			denied := endpoint.deniedDatagrams.Swap(0)
			oversized := endpoint.oversizedDatagrams.Swap(0)
			fields, trafficActive := endpoint.traffic.drain()
			if received == 0 && denied == 0 && oversized == 0 && !trafficActive {
				continue
			}
			fields["event"] = "udp_endpoint_summary"
			fields["local_address"] = endpoint.connection.LocalAddr().String()
			fields["interval_ms"] = summaryInterval.Milliseconds()
			fields["received_datagrams"] = received
			fields["denied_datagrams"] = denied
			fields["oversized_datagrams"] = oversized
			endpoint.logger.WithComponent("proxy_udp").InfoWithFields(
				"UDP endpoint traffic summary",
				fields,
			)
		}
	}
}

// SetResponder publishes one eligible binding, or nil when the primary is absent.
// Writes admitted before a change may finish on the shared socket.
func (endpoint *Endpoint) SetResponder(binding *Binding) {
	endpoint.responder.Store(binding)
}

// Close stops the read loop and releases the UDP socket.
func (endpoint *Endpoint) Close() {
	endpoint.stop()
	endpoint.waitGroup.Wait()
}

func (endpoint *Endpoint) stop() {
	endpoint.closeOnce.Do(func() {
		endpoint.cancel()
		endpoint.connection.Close()
	})
}
