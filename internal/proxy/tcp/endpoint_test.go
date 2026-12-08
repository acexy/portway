package tcp

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/logging"
)

type acceptEvent struct {
	connection net.Conn
	err        error
}

type controlledListener struct {
	events chan acceptEvent
	closed chan struct{}
}

func (listener *controlledListener) Accept() (net.Conn, error) {
	select {
	case event := <-listener.events:
		return event.connection, event.err
	case <-listener.closed:
		return nil, net.ErrClosed
	}
}

func (listener *controlledListener) Close() error {
	close(listener.closed)
	return nil
}

func (*controlledListener) Addr() net.Addr { return &net.TCPAddr{} }

func newControlledEndpoint(t *testing.T) (*Endpoint, *controlledListener) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	listener := &controlledListener{events: make(chan acceptEvent, 1), closed: make(chan struct{})}
	return &Endpoint{context: ctx, cancel: cancel, logger: logging.New("test"), listener: listener}, listener
}

func TestEndpointRetryAndDispatchAtAcceptReturn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		endpoint, listener := newControlledEndpoint(t)
		var handled, failures atomic.Int32
		endpoint.SetHandler(func(net.Conn) { t.Error("retired handler received visitor") })
		endpoint.Start(func() { failures.Add(1) })
		synctest.Wait()
		endpoint.SetHandler(func(conn net.Conn) {
			handled.Add(1)
			conn.Close()
		})
		listener.events <- acceptEvent{err: syscall.EMFILE}
		synctest.Wait()
		client, server := net.Pipe()
		defer client.Close()
		listener.events <- acceptEvent{connection: server}
		synctest.Wait()
		if handled.Load() != 0 {
			t.Fatal("retry did not back off")
		}
		time.Sleep(5 * time.Millisecond) // Advance the virtual clock to the first retry.
		synctest.Wait()
		if handled.Load() != 1 || failures.Load() != 0 {
			t.Fatalf("handled = %d, failures = %d", handled.Load(), failures.Load())
		}
		listener.events <- acceptEvent{err: errors.New("permanent listener failure")}
		synctest.Wait()
		endpoint.Close()
		if failures.Load() != 1 {
			t.Fatalf("failure notifications = %d", failures.Load())
		}
		select {
		case <-listener.closed:
		default:
			t.Fatal("failed endpoint retained its socket")
		}
	})
}

func TestEndpointCloseInterruptsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		endpoint, listener := newControlledEndpoint(t)
		endpoint.Start(func() { t.Error("normal close reported a failure") })
		listener.events <- acceptEvent{err: syscall.EMFILE}
		synctest.Wait()
		before := time.Now()
		endpoint.Close()
		if elapsed := time.Since(before); elapsed != 0 {
			t.Fatalf("close waited for retry timer: %v", elapsed)
		}
	})
}
