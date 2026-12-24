package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/client"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
)

func TestUDPProxyEndToEnd(t *testing.T) {
	runTransportCases(t, runUDPProxyEndToEnd)
}

func TestUDPMirrorProxyEndToEnd(t *testing.T) {
	runTransportCases(t, runUDPMirrorProxyEndToEnd)
}

func runUDPMirrorProxyEndToEnd(t *testing.T, serverConfiguration config.ServerConfig, clientConfiguration config.ClientConfig) {
	primaryConnection, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer primaryConnection.Close()
	primaryContext, cancelPrimary := context.WithCancel(context.Background())
	defer cancelPrimary()
	go runUDPEchoServer(primaryContext, primaryConnection)

	mirrorConnection, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer mirrorConnection.Close()
	mirrorReceived := make(chan []byte, 32)
	go func() {
		buffer := make([]byte, 1024)
		for {
			length, source, readError := mirrorConnection.ReadFromUDP(buffer)
			if readError != nil {
				return
			}
			mirrorReceived <- append([]byte(nil), buffer[:length]...)
			_, _ = mirrorConnection.WriteToUDP([]byte("mirror-response"), source)
		}
	}()

	proxyAddress := reserveUDPAddress(t)
	proxyPort := uint16(proxyAddress.Port)
	primaryToken := "udp-primary-token-with-at-least-32-random-bytes"
	mirrorToken := "udp-mirror-token-with-at-least-32-random-bytes"
	serverConfiguration.Proxies.BindIP = "127.0.0.1"
	serverConfiguration.Authentication.SharedToken = nil
	permission := func(clientID string, token string) config.GovernedClientConfig {
		return config.GovernedClientConfig{
			Authentication: config.ClientAuthenticationConfig{ClientID: clientID, Token: token},
			Permissions: config.GovernedPermissions{Proxies: config.GovernedProxyPermissions{
				UDP:    &config.ProxyPermission{PortRanges: []config.PortRange{{Start: proxyPort, End: proxyPort}}},
				Limits: config.DefaultProxyPermissionLimits(),
			}},
		}
	}
	serverConfiguration.GovernedClients = map[string]config.GovernedClientConfig{
		"primary-client": permission("primary-client", primaryToken),
		"mirror-client":  permission("mirror-client", mirrorToken),
	}
	serverConfiguration.Proxies.Mirror.Governed = []config.ProxyMirrorGroupConfig{{
		Name: "udp-mirror", Type: "udp", Public: mirrorPublicConfig(proxyPort),
		PrimaryClientID: "primary-client", ClientIDs: []string{"primary-client", "mirror-client"},
	}}

	serverContext, cancelServer := context.WithCancel(context.Background())
	serverErrors := make(chan error, 1)
	serverService := NewService(logging.New("test-udp-mirror-server"), serverConfiguration)
	go func() { serverErrors <- serverService.Run(serverContext) }()

	type runningClient struct {
		cancel context.CancelFunc
		errors chan error
	}
	startClient := func(clientID string, token string, localPort uint16) runningClient {
		ctx, cancel := context.WithCancel(context.Background())
		errors := make(chan error, 1)
		configuration := clientConfiguration
		configuration.Authentication = config.ClientAuthenticationConfig{ClientID: clientID, Token: token}
		configuration.Proxies = []config.ProxyConfig{{
			Name: clientID + "-udp", Type: "udp",
			Local:  config.EndpointConfig{IP: "127.0.0.1", Port: localPort},
			Public: config.ProxyPublicConfig{Port: proxyPort},
		}}
		service := client.NewService(logging.New("test-udp-mirror-client"), configuration)
		go func() { errors <- service.Run(ctx) }()
		return runningClient{cancel: cancel, errors: errors}
	}
	clients := []runningClient{
		startClient("primary-client", primaryToken, uint16(primaryConnection.LocalAddr().(*net.UDPAddr).Port)),
	}
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		nil,
		protocol.ProxyTypeUDP,
		1,
	)
	clients = append(
		clients,
		startClient("mirror-client", mirrorToken, uint16(mirrorConnection.LocalAddr().(*net.UDPAddr).Port)),
	)
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		clients[1].errors,
		protocol.ProxyTypeUDP,
		2,
	)

	visitor, err := net.DialUDP("udp", nil, proxyAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	payload := []byte("udp-mirror-payload")
	response := make([]byte, 1024)
	deadline := time.Now().Add(20 * time.Second)
	primaryResponded := false
	mirrorObserved := false
	for {
		if _, err := visitor.Write(payload); err != nil {
			t.Fatal(err)
		}
		_ = visitor.SetReadDeadline(time.Now().Add(time.Second))
		length, _, readError := visitor.ReadFromUDP(response)
		if readError == nil {
			if string(response[:length]) != string(payload) {
				t.Fatalf("visitor received non-primary response %q", response[:length])
			}
			primaryResponded = true
		}
		select {
		case mirrored := <-mirrorReceived:
			if string(mirrored) != string(payload) {
				t.Fatalf("mirror received %q", mirrored)
			}
			mirrorObserved = true
		default:
		}
		if primaryResponded && mirrorObserved {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("UDP mirror did not become ready: %v", readError)
		}
	}
	for {
		select {
		case <-mirrorReceived:
		default:
			goto mirrorQueueDrained
		}
	}

mirrorQueueDrained:
	clients[1].cancel()
	if err := waitServiceResult(clients[1].errors); err != nil {
		t.Fatalf("UDP mirror client stopped with error: %v", err)
	}
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		nil,
		protocol.ProxyTypeUDP,
		1,
	)
	rejoined := startClient(
		"mirror-client",
		mirrorToken,
		uint16(mirrorConnection.LocalAddr().(*net.UDPAddr).Port),
	)
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		rejoined.errors,
		protocol.ProxyTypeUDP,
		2,
	)
	rejoinPayload := []byte("udp-mirror-rejoin-payload")
	deadline = time.Now().Add(20 * time.Second)
	for {
		if _, err := visitor.Write(rejoinPayload); err != nil {
			t.Fatal(err)
		}
		_ = visitor.SetReadDeadline(time.Now().Add(time.Second))
		length, _, readError := visitor.ReadFromUDP(response)
		if readError == nil && string(response[:length]) != string(rejoinPayload) {
			t.Fatalf("visitor received non-primary response after rejoin %q", response[:length])
		}
		select {
		case mirrored := <-mirrorReceived:
			if string(mirrored) == string(rejoinPayload) {
				goto rejoinedMirrorObserved
			}
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("rejoined UDP mirror did not receive live visitor datagram: %v", readError)
		}
	}

rejoinedMirrorObserved:

	clients[0].cancel()
	rejoined.cancel()
	for _, running := range []runningClient{clients[0], rejoined} {
		if err := waitServiceResult(running.errors); err != nil {
			t.Fatalf("UDP mirror client stopped with error: %v", err)
		}
	}
	cancelServer()
	if err := waitServiceResult(serverErrors); err != nil {
		t.Fatalf("UDP mirror server stopped with error: %v", err)
	}
}

func runUDPProxyEndToEnd(t *testing.T, serverConfig config.ServerConfig, clientConfig config.ClientConfig) {
	t.Helper()
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go runUDPEchoServer(t.Context(), echo)
	address := reserveUDPAddress(t)
	clientConfig.Authentication.ClientID = "udp-echo"
	clientConfig.Proxies = []config.ProxyConfig{{
		Name: "echo", Type: protocol.ProxyTypeUDP,
		Local:  config.EndpointConfig{IP: "127.0.0.1", Port: uint16(echo.LocalAddr().(*net.UDPAddr).Port)},
		Public: config.ProxyPublicConfig{Port: uint16(address.Port)},
	}}
	startTestServices(t, serverConfig, clientConfig)
	requireUDPEcho(t, address)
}

func requireUDPEcho(t *testing.T, address *net.UDPAddr) {
	t.Helper()
	visitor, err := net.DialUDP("udp", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	message := []byte("Portway UDP echo")
	// Leave room to detect an overlong datagram instead of accepting its prefix.
	response := make([]byte, len(message)+1)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if err := visitor.SetDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, err := visitor.Write(message); err != nil {
			t.Fatal(err)
		}
		length, err := visitor.Read(response)
		if err == nil {
			if string(response[:length]) != string(message) {
				t.Fatalf("unexpected UDP echo: %q", response[:length])
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("UDP listener %v did not become ready: %v", address, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func runUDPEchoServer(ctx context.Context, connection *net.UDPConn) {
	stopContextClose := context.AfterFunc(ctx, func() {
		connection.Close()
	})
	defer stopContextClose()
	buffer := make([]byte, 65535)
	for {
		length, source, err := connection.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		if _, err := connection.WriteToUDP(buffer[:length], source); err != nil {
			return
		}
	}
}
