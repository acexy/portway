package tcp

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/security/ipfilter"
)

// Endpoint owns one public TCP listener and its visitor accept loop.
type Endpoint struct {
	context   context.Context
	cancel    context.CancelFunc
	logger    *logging.Logger
	listener  net.Listener
	mutex     sync.RWMutex
	handler   func(net.Conn)
	closeOnce sync.Once
	startOnce sync.Once
	waitGroup sync.WaitGroup
}

// Listen creates a TCP endpoint without starting its accept loop.
func Listen(
	ctx context.Context,
	logger *logging.Logger,
	address string,
	sourceFilter *ipfilter.Filter,
) (*Endpoint, error) {
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	listener = ipfilter.WrapListenerFor(listener, sourceFilter, "tcp_proxy")
	endpointContext, cancel := context.WithCancel(ctx)
	return &Endpoint{context: endpointContext, cancel: cancel, logger: logger, listener: listener}, nil
}

// SetHandler atomically changes the owner of newly accepted visitors.
func (endpoint *Endpoint) SetHandler(handler func(net.Conn)) {
	endpoint.mutex.Lock()
	endpoint.handler = handler
	endpoint.mutex.Unlock()
}

// Start reports a permanent failure after the accept loop has returned and the
// listener is closed. The callback must not join this endpoint.
func (endpoint *Endpoint) Start(onFailure func()) {
	endpoint.startOnce.Do(func() {
		endpoint.waitGroup.Go(func() {
			if err := endpoint.acceptVisitors(); err != nil {
				endpoint.stopListening()
				endpoint.logger.WithField("local_address", endpoint.listener.Addr().String()).Error("TCP proxy listener failed", err)
				onFailure()
			}
		})
	})
}

func (endpoint *Endpoint) acceptVisitors() error {
	const minimumDelay = 5 * time.Millisecond
	const maximumDelay = time.Second
	delay := minimumDelay
	for {
		connection, err := endpoint.listener.Accept()
		if err != nil {
			if endpoint.context.Err() != nil {
				return nil
			}
			if !retryableAcceptError(err) {
				return err
			}
			timer := time.NewTimer(delay)
			select {
			case <-endpoint.context.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			delay = min(delay*2, maximumDelay)
			continue
		}
		delay = minimumDelay
		endpoint.mutex.RLock()
		handler := endpoint.handler
		endpoint.mutex.RUnlock()
		if handler == nil {
			connection.Close()
			continue
		}
		handler(connection)
	}
}

func retryableAcceptError(err error) bool {
	return errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM)
}

func (endpoint *Endpoint) stopListening() {
	endpoint.closeOnce.Do(func() {
		endpoint.cancel()
		endpoint.listener.Close()
	})
}

// Close interrupts Accept or backoff and joins the endpoint task.
func (endpoint *Endpoint) Close() {
	endpoint.stopListening()
	endpoint.waitGroup.Wait()
}
