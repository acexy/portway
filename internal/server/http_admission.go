package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"
)

const maxPublicHTTPConnections = 4096
const publicTLSHandshakeTimeout = 10 * time.Second

// httpAdmission counts sockets until Close, including pre-header, idle and
// hijacked connections. Only the public HTTP and HTTPS listeners share a budget.
type httpAdmission struct {
	mutex       sync.Mutex
	connections map[*admittedHTTPConnection]struct{}
	limit       int
	closed      bool
	handshakes  sync.WaitGroup
}

func newHTTPAdmission(limit int) *httpAdmission {
	return &httpAdmission{limit: limit, connections: make(map[*admittedHTTPConnection]struct{})}
}

type admittedHTTPListener struct {
	net.Listener
	admission *httpAdmission
	tlsConfig *tls.Config
}

type admittedHTTPConnection struct {
	net.Conn
	once      sync.Once
	admission *httpAdmission
	timer     *time.Timer
}

func (admission *httpAdmission) wrap(listener net.Listener, configuration *tls.Config) net.Listener {
	return &admittedHTTPListener{Listener: listener, admission: admission, tlsConfig: configuration}
}

func (listener *admittedHTTPListener) Accept() (net.Conn, error) {
	for {
		connection, err := listener.Listener.Accept()
		if err != nil {
			return nil, err
		}
		admission := listener.admission
		admission.mutex.Lock()
		if admission.closed {
			admission.mutex.Unlock()
			_ = connection.Close()
			return nil, net.ErrClosed
		}
		if len(admission.connections) >= admission.limit {
			admission.mutex.Unlock()
			_ = connection.Close()
			continue
		}
		tracked := &admittedHTTPConnection{Conn: connection, admission: admission}
		admission.connections[tracked] = struct{}{}
		var accepted net.Conn = tracked
		if listener.tlsConfig != nil {
			secure := tls.Server(tracked, listener.tlsConfig)
			// This independent timer also applies when header deadlines are disabled.
			tracked.timer = time.AfterFunc(publicTLSHandshakeTimeout, func() {
				_ = tracked.Close()
			})
			admission.handshakes.Go(func() {
				err := secure.Handshake()
				admission.mutex.Lock()
				tracked.timer.Stop()
				admission.mutex.Unlock()
				if err != nil {
					_ = tracked.Close()
				}
			})
			accepted = secure
		}
		admission.mutex.Unlock()
		return accepted, nil
	}
}

func (connection *admittedHTTPConnection) Close() error {
	var err error
	connection.once.Do(func() {
		err = connection.Conn.Close()
		connection.admission.mutex.Lock()
		if connection.timer != nil {
			connection.timer.Stop()
		}
		delete(connection.admission.connections, connection)
		connection.admission.mutex.Unlock()
	})
	return err
}

// CloseWrite preserves half-close for hijacked public HTTP connections.
func (connection *admittedHTTPConnection) CloseWrite() error {
	closeWriter, ok := connection.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("public HTTP connection does not support write half-close")
	}
	return closeWriter.CloseWrite()
}

// CloseRead preserves read half-close for hijacked public HTTP connections.
func (connection *admittedHTTPConnection) CloseRead() error {
	closeReader, ok := connection.Conn.(interface{ CloseRead() error })
	if !ok {
		return errors.New("public HTTP connection does not support read half-close")
	}
	return closeReader.CloseRead()
}

func (admission *httpAdmission) close() {
	admission.mutex.Lock()
	admission.closed = true
	connections := coll.MapKeys(admission.connections)
	admission.mutex.Unlock()
	for _, connection := range connections {
		_ = connection.Close()
	}
	admission.handshakes.Wait()
}

// Attach requests to the lifetime of the owning server.
func httpBaseContext(ctx context.Context) func(net.Listener) context.Context {
	return func(net.Listener) context.Context { return ctx }
}
