package token

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

var _ transport.Client = (*Client)(nil)
var _ transport.ClientSession = (*clientSession)(nil)

// Client adapts token-protected TCP connections to the common transport client contract.
type Client struct {
	address        string
	token          string
	nextGeneration atomic.Uint64
}

// NewClient creates a TCP token transport client.
func NewClient(address string, token string) *Client {
	return &Client{
		address: address,
		token:   token,
	}
}

// Connect establishes the control connection for a new transport generation.
func (client *Client) Connect(ctx context.Context) (transport.ClientSession, error) {
	generation := transport.Generation(client.nextGeneration.Add(1))
	connection, err := DialToken(ctx, client.address, client.token, protocol.RoleControl)
	if err != nil {
		return nil, err
	}
	sessionContext, cancel := context.WithCancel(context.Background())
	return &clientSession{
		address:      connection.RemoteAddr().String(),
		token:        client.token,
		control:      connection,
		connectionID: transport.ConnectionID(fmt.Sprintf("tcp-client-%d", generation)),
		generation:   generation,
		context:      sessionContext,
		cancel:       cancel,
	}, nil
}

type clientSession struct {
	address      string
	token        string
	control      transport.Stream
	connectionID transport.ConnectionID
	generation   transport.Generation
	context      context.Context
	cancel       context.CancelFunc
	closeOnce    sync.Once
	closeError   error
}

func (session *clientSession) ControlStream() transport.Stream {
	return session.control
}

func (session *clientSession) OpenDataStream(ctx context.Context) (transport.Stream, error) {
	if session.context.Err() != nil {
		return nil, net.ErrClosed
	}
	dialContext, cancel := context.WithCancel(ctx)
	defer cancel()
	stopSessionCancel := context.AfterFunc(session.context, cancel)
	defer stopSessionCancel()
	stream, err := DialToken(
		dialContext,
		session.address,
		session.token,
		protocol.RoleData,
	)
	// The cancellation callback can race a successful handshake. Check the
	// generation itself before transferring ownership of an independent socket.
	if session.context.Err() != nil {
		if stream != nil {
			_ = stream.Close()
		}
		return nil, net.ErrClosed
	}
	return stream, err
}

func (session *clientSession) ConnectionID() transport.ConnectionID {
	return session.connectionID
}

func (session *clientSession) Generation() transport.Generation {
	return session.generation
}

func (session *clientSession) Close() error {
	session.closeOnce.Do(func() {
		session.cancel()
		session.closeError = session.control.Close()
	})
	return session.closeError
}
