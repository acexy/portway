package quic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"

	quicgo "github.com/quic-go/quic-go"

	"github.com/acexy/portway/internal/transport"
)

var _ transport.Client = (*Client)(nil)
var _ transport.ClientSession = (*clientSession)(nil)

// ClientConfig contains the QUIC client transport settings.
type ClientConfig struct {
	Address    string
	ServerName string
	CAFile     string
	Token      string
}

// Client establishes Token-authenticated QUIC transport sessions.
type Client struct {
	configuration  ClientConfig
	tlsConfig      *tls.Config
	nextGeneration atomic.Uint64
}

// NewClient validates TLS trust settings and creates a QUIC transport client.
func NewClient(configuration ClientConfig) (*Client, error) {
	tlsConfig, err := newClientTLSConfig(configuration.ServerName, configuration.CAFile)
	if err != nil {
		return nil, err
	}
	return &Client{
		configuration: configuration,
		tlsConfig:     tlsConfig,
	}, nil
}

// Connect establishes one QUIC connection and authenticates its control stream.
func (client *Client) Connect(ctx context.Context) (transport.ClientSession, error) {
	generation := transport.Generation(client.nextGeneration.Add(1))
	dialContext, cancelDial := context.WithTimeout(ctx, authenticationTimeout)
	defer cancelDial()
	address, err := resolveServerAddress(dialContext, client.configuration.Address)
	if err != nil {
		return nil, err
	}
	connection, err := quicgo.DialAddr(
		dialContext,
		address.String(),
		client.tlsConfig.Clone(),
		quicConfig(disableIncomingStreams),
	)
	if err != nil {
		dialError := fmt.Errorf(
			"dial QUIC server %q: %w",
			client.configuration.Address,
			err,
		)
		return nil, classifyDialError(dialError)
	}
	controlStream, err := connection.OpenStreamSync(ctx)
	if err != nil {
		connection.CloseWithError(applicationErrorProtocol, "open control stream")
		return nil, fmt.Errorf("open QUIC control stream: %w", err)
	}
	if err := authenticateClient(ctx, controlStream, client.configuration.Token); err != nil {
		errorCode := applicationErrorProtocol
		if errors.Is(err, transport.ErrAuthentication) {
			errorCode = applicationErrorAuth
		}
		connection.CloseWithError(errorCode, "QUIC authentication failed")
		return nil, err
	}
	return &clientSession{
		connection:   connection,
		control:      newStream(controlStream, connection, true),
		connectionID: transport.ConnectionID(fmt.Sprintf("quic-client-%d", generation)),
		generation:   generation,
	}, nil
}

// DialAddr opens a socket before resolving its address without a context.
// Resolve first under the dial budget and keep the configured TLS identity.
func resolveServerAddress(ctx context.Context, address string) (netip.AddrPort, error) {
	if err := ctx.Err(); err != nil {
		return netip.AddrPort{}, err
	}
	host, port, err := transport.SplitServerAddress(address)
	if err != nil {
		return netip.AddrPort{}, transport.Permanent(err)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), port), nil
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolve QUIC server: %w", err)
	}
	if len(addresses) == 0 {
		return netip.AddrPort{}, errors.New("QUIC server has no IP addresses")
	}
	// Preserve net.ResolveUDPAddr's preference for IPv4 on dual-stack hosts.
	for _, ip := range addresses {
		if ip = ip.Unmap(); ip.Is4() {
			return netip.AddrPortFrom(ip, port), nil
		}
	}
	return netip.AddrPortFrom(addresses[0], port), nil
}

func classifyDialError(err error) error {
	var certificateError *tls.CertificateVerificationError
	if errors.As(err, &certificateError) {
		return transport.Permanent(err)
	}

	var versionError *quicgo.VersionNegotiationError
	if errors.As(err, &versionError) {
		return transport.Permanent(err)
	}

	var quicTransportError *quicgo.TransportError
	if !errors.As(err, &quicTransportError) {
		return err
	}
	if quicTransportError.ErrorCode.IsCryptoError() {
		return transport.Permanent(err)
	}
	switch quicTransportError.ErrorCode {
	case quicgo.FrameEncodingError,
		quicgo.TransportParameterError,
		quicgo.ProtocolViolation:
		return transport.Permanent(err)
	default:
		return err
	}
}

type clientSession struct {
	connection   *quicgo.Conn
	control      transport.Stream
	connectionID transport.ConnectionID
	generation   transport.Generation
}

func (session *clientSession) ControlStream() transport.Stream {
	return session.control
}

func (session *clientSession) OpenDataStream(ctx context.Context) (transport.Stream, error) {
	quicStream, err := session.connection.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("open QUIC data stream: %w", err)
	}
	return newStream(quicStream, session.connection, false), nil
}

func (session *clientSession) ConnectionID() transport.ConnectionID {
	return session.connectionID
}

func (session *clientSession) Generation() transport.Generation {
	return session.generation
}

func (session *clientSession) Close() error {
	return session.control.Close()
}

func newClientTLSConfig(serverName string, caFile string) (*tls.Config, error) {
	var rootCertificates *x509.CertPool
	if caFile != "" {
		certificateData, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read QUIC CA file: %w", err)
		}
		// An explicit CA file defines an isolated trust domain. Operators can
		// leave it empty when the operating-system trust store is intended.
		rootCertificates = x509.NewCertPool()
		if !rootCertificates.AppendCertsFromPEM(certificateData) {
			return nil, errors.New("QUIC CA file contains no valid certificates")
		}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: serverName,
		RootCAs:    rootCertificates,
		NextProtos: []string{alpn},
	}, nil
}
