package server

import (
	"context"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/client"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/transport"
)

func TestInboundAdmissionIsBoundedAndReusable(t *testing.T) {
	service := NewService(logging.New("test"), config.DefaultServer())
	releases := make([]func(), 0, maxUnaffiliatedInboundConnections)
	for range maxUnaffiliatedInboundConnections {
		release, admitted := service.acquireInboundAdmission()
		if !admitted {
			t.Fatal("inbound admission rejected before reaching its limit")
		}
		releases = append(releases, release)
	}
	if _, admitted := service.acquireInboundAdmission(); admitted {
		t.Fatal("inbound admission exceeded its hard limit")
	}
	releases[0]()
	releases[0]()
	release, admitted := service.acquireInboundAdmission()
	if !admitted {
		t.Fatal("released inbound admission capacity was not reusable")
	}
	release()
	for _, release := range releases[1:] {
		release()
	}
}

type testStream struct {
	net.Conn
}

func (stream testStream) CloseWrite() error {
	return stream.Close()
}

func runTransportCases(t *testing.T, run func(*testing.T, config.ServerConfig, config.ClientConfig)) {
	t.Helper()
	for _, kind := range []transport.Type{transport.TypeTCP, transport.TypeQUIC} {
		t.Run(string(kind), func(t *testing.T) {
			server, client := testTransportConfigurations(t, kind)
			run(t, server, client)
		})
	}
}

func testTransportConfigurations(
	t testing.TB,
	transportType transport.Type,
) (config.ServerConfig, config.ClientConfig) {
	t.Helper()
	serverConfiguration := config.DefaultServer()
	serverConfiguration.Proxies.BindIP = "127.0.0.1"
	clientConfiguration := config.DefaultClient()
	if transportType == transport.TypeQUIC {
		certificateFile, keyFile := writeQUICServerCertificate(t)
		address := reserveUDPAddress(t).String()
		serverConfiguration.Transport.Type = transport.TypeQUIC
		serverConfiguration.Transport.ListenAddress = address
		serverConfiguration.Transport.QUIC.CertFile = certificateFile
		serverConfiguration.Transport.QUIC.KeyFile = keyFile
		clientConfiguration.Transport.Type = transport.TypeQUIC
		clientConfiguration.Transport.ServerAddress = address
		clientConfiguration.Transport.QUIC.ServerName = "localhost"
		clientConfiguration.Transport.QUIC.CAFile = certificateFile
	} else {
		address := reserveTCPAddress(t).String()
		serverConfiguration.Transport.ListenAddress = address
		clientConfiguration.Transport.ServerAddress = address
	}
	token := rand.Text() + rand.Text()
	serverConfiguration.Authentication.Shared = config.SharedAuthenticationConfig{Enabled: true, Token: token}
	clientConfiguration.Authentication.Token = token
	return serverConfiguration, clientConfiguration
}

// Always stop the client before the server, including on a failed assertion.
func startTestServices(t testing.TB, serverConfig config.ServerConfig, clientConfig config.ClientConfig) {
	t.Helper()
	serverContext, cancelServer := context.WithCancel(context.Background())
	clientContext, cancelClient := context.WithCancel(context.Background())
	serverErrors, clientErrors := make(chan error, 1), make(chan error, 1)
	t.Cleanup(func() {
		cancelClient()
		if err := waitServiceResult(clientErrors); err != nil {
			t.Errorf("stop test client: %v", err)
		}
		cancelServer()
		if err := waitServiceResult(serverErrors); err != nil {
			t.Errorf("stop test server: %v", err)
		}
	})
	server := NewService(logging.New("test-server"), serverConfig)
	clientService := client.NewService(logging.New("test-client"), clientConfig)
	go func() { serverErrors <- server.Run(serverContext) }()
	go func() { clientErrors <- clientService.Run(clientContext) }()
}

func waitServiceResult(results <-chan error) error {
	select {
	case err := <-results:
		return err
	case <-time.After(5 * time.Second):
		return context.DeadlineExceeded
	}
}
