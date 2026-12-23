package server

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/client"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func mirrorPublicConfig(port uint16) config.ProxyMirrorPublicConfig {
	return config.ProxyMirrorPublicConfig{
		PortRanges: []config.PortRange{{Start: port, End: port}},
	}
}

func TestTCPProxyEndToEnd(t *testing.T) {
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	echoAddress := echoListener.Addr().(*net.TCPAddr)
	echoContext, cancelEcho := context.WithCancel(context.Background())
	defer cancelEcho()
	go runEchoServer(echoContext, echoListener)

	serverAddress := reserveTCPAddress(t)
	proxyAddress := reserveTCPAddress(t)
	proxyPort := uint16(proxyAddress.Port)
	token := "test-token-with-at-least-32-random-bytes"

	serverContext, cancelServer := context.WithCancel(context.Background())
	serverErrors := make(chan error, 1)
	serverService := NewService(logging.New("test-server"), config.ServerConfig{
		Transport: config.ServerTransportConfig{
			Type:          transport.TypeTCP,
			ListenAddress: serverAddress.String(),
		},
		Proxies: config.ServerProxyConfig{
			BindIP: "127.0.0.1",
			HTTP:   config.DefaultServer().Proxies.HTTP,
			UDP:    config.DefaultServer().Proxies.UDP,
		},
		LogLevel: config.LogLevelInfo,
		Authentication: config.ServerAuthenticationConfig{
			SharedToken: &token,
		},
	})
	go func() {
		serverErrors <- serverService.Run(serverContext)
	}()

	clientContext, cancelClient := context.WithCancel(context.Background())
	clientErrors := make(chan error, 1)
	clientService := client.NewService(logging.New("test-client"), config.ClientConfig{
		Transport: config.ClientTransportConfig{
			Type:          transport.TypeTCP,
			ServerAddress: serverAddress.String(),
		},
		LogLevel: config.LogLevelInfo,
		Authentication: config.ClientAuthenticationConfig{
			ClientID: "end-to-end-client",
			Token:    token,
		},
		Proxies: []config.ProxyConfig{
			{
				Name:   "echo",
				Type:   "tcp",
				Local:  config.EndpointConfig{IP: "127.0.0.1", Port: uint16(echoAddress.Port)},
				Public: config.ProxyPublicConfig{Port: proxyPort},
			},
		},
	})
	go func() {
		clientErrors <- clientService.Run(clientContext)
	}()

	visitor := dialWithRetry(t, proxyAddress.String(), 10*time.Second)
	message := []byte("portway TCP end-to-end")
	if _, err := visitor.Write(message); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(message))
	if _, err := io.ReadFull(visitor, response); err != nil {
		t.Fatal(err)
	}
	if string(response) != string(message) {
		t.Fatalf("unexpected proxy response %q", response)
	}
	visitor.Close()

	cancelClient()
	select {
	case err := <-clientErrors:
		if err != nil {
			t.Fatalf("client stopped with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not stop")
	}

	cancelServer()
	select {
	case err := <-serverErrors:
		if err != nil {
			t.Fatalf("server stopped with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}

func runTransportCases(t *testing.T, run func(*testing.T, config.ServerConfig, config.ClientConfig)) {
	t.Helper()
	for _, kind := range []transport.Type{transport.TypeTCP, transport.TypeQUIC} {
		t.Run(string(kind), func(t *testing.T) {
			server, client := benchmarkTransportConfigurations(t, kind)
			run(t, server, client)
		})
	}
}

func TestTCPMirrorProxyEndToEnd(t *testing.T) {
	runTransportCases(t, runTCPMirrorProxyEndToEnd)
}

func runTCPMirrorProxyEndToEnd(t *testing.T, serverConfiguration config.ServerConfig, clientConfiguration config.ClientConfig) {
	primaryListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer primaryListener.Close()
	primaryContext, cancelPrimary := context.WithCancel(context.Background())
	defer cancelPrimary()
	go runEchoServer(primaryContext, primaryListener)

	mirrorListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mirrorListener.Close()
	mirrorReceived := make(chan []byte, 2)
	mirrorConnected := make(chan int, 2)
	mirrorReady := []chan byte{make(chan byte, 256), make(chan byte, 256)}
	mirrorPayloads := [][]byte{
		[]byte("mirror-payload"),
		[]byte("mirror-rejoin-payload"),
	}
	go func() {
		for index, expected := range mirrorPayloads {
			connection, acceptError := mirrorListener.Accept()
			if acceptError != nil {
				return
			}
			mirrorConnected <- index
			payload := make([]byte, len(expected))
			// Registration and local Accept precede publication of the data link.
			// Consume probes until this member demonstrably receives visitor input.
			for {
				if _, readError := io.ReadFull(connection, payload[:1]); readError != nil {
					connection.Close()
					return
				}
				if payload[0] != 0 {
					break
				}
				select {
				case mirrorReady[index] <- 0:
				default:
				}
			}
			if _, readError := io.ReadFull(connection, payload[1:]); readError == nil {
				mirrorReceived <- payload
			}
			_ = connection.Close()
		}
	}()

	proxyAddress := reserveTCPAddress(t)
	proxyPort := uint16(proxyAddress.Port)
	primaryToken := "primary-token-with-at-least-32-random-bytes"
	mirrorToken := "mirror-token-with-at-least-32-random-bytes"
	serverConfiguration.Proxies.BindIP = "127.0.0.1"
	serverConfiguration.Authentication.SharedToken = nil
	permission := func(clientID string, token string) config.GovernedClientConfig {
		limits := config.DefaultProxyPermissionLimits()
		return config.GovernedClientConfig{
			Authentication: config.ClientAuthenticationConfig{ClientID: clientID, Token: token},
			Permissions: config.GovernedPermissions{Proxies: config.GovernedProxyPermissions{
				TCP:    &config.ProxyPermission{PortRanges: []config.PortRange{{Start: proxyPort, End: proxyPort}}},
				Limits: limits,
			}},
		}
	}
	serverConfiguration.GovernedClients = map[string]config.GovernedClientConfig{
		"primary-client": permission("primary-client", primaryToken),
		"mirror-client":  permission("mirror-client", mirrorToken),
	}
	serverConfiguration.Proxies.Mirror.Governed = []config.ProxyMirrorGroupConfig{{
		Name: "mirror-group", Type: "tcp",
		Public:          mirrorPublicConfig(proxyPort),
		PrimaryClientID: "primary-client", ClientIDs: []string{"primary-client", "mirror-client"},
	}}

	serverContext, cancelServer := context.WithCancel(context.Background())
	serverErrors := make(chan error, 1)
	serverService := NewService(logging.New("test-mirror-server"), serverConfiguration)
	go func() { serverErrors <- serverService.Run(serverContext) }()

	type runningMirrorClient struct {
		cancel context.CancelFunc
		errors chan error
	}
	startClient := func(clientID string, token string, localPort uint16) runningMirrorClient {
		clientContext, cancel := context.WithCancel(context.Background())
		errors := make(chan error, 1)
		configuration := clientConfiguration
		configuration.Authentication = config.ClientAuthenticationConfig{ClientID: clientID, Token: token}
		configuration.Proxies = []config.ProxyConfig{{
			Name: clientID + "-proxy", Type: "tcp",
			Local:  config.EndpointConfig{IP: "127.0.0.1", Port: localPort},
			Public: config.ProxyPublicConfig{Port: proxyPort},
		}}
		service := client.NewService(logging.New("test-mirror-client"), configuration)
		go func() { errors <- service.Run(clientContext) }()
		return runningMirrorClient{cancel: cancel, errors: errors}
	}
	clients := []runningMirrorClient{
		startClient("primary-client", primaryToken, uint16(primaryListener.Addr().(*net.TCPAddr).Port)),
	}
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		nil,
		protocol.ProxyTypeTCP,
		1,
	)
	clients = append(
		clients,
		startClient("mirror-client", mirrorToken, uint16(mirrorListener.Addr().(*net.TCPAddr).Port)),
	)
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		clients[1].errors,
		protocol.ProxyTypeTCP,
		2,
	)

	payload := []byte("mirror-payload")
	visitor, err := net.DialTimeout("tcp", proxyAddress.String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	exchangeRecoveryTCP(t, visitor, mirrorReady[0], 0)
	if err := visitor.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := visitor.Write(payload); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, len(payload))
	readResponse := func(response []byte) error {
		// A delayed probe echo may precede the business payload.
		for {
			if _, err := io.ReadFull(visitor, response[:1]); err != nil {
				return err
			}
			if response[0] != 0 {
				break
			}
		}
		_, err := io.ReadFull(visitor, response[1:])
		return err
	}
	if err := readResponse(response); err != nil {
		t.Fatal(err)
	}
	if string(response) != string(payload) {
		t.Fatalf("unexpected primary response %q", response)
	}
	select {
	case mirrored := <-mirrorReceived:
		if string(mirrored) != string(payload) {
			t.Fatalf("mirror received %q", mirrored)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("mirror client did not receive payload")
	}
	select {
	case connected := <-mirrorConnected:
		if connected != 0 {
			t.Fatalf("unexpected initial mirror connection %d", connected)
		}
	default:
		t.Fatal("initial mirror data link was not observed")
	}

	clients[1].cancel()
	if err := waitServiceResult(clients[1].errors); err != nil {
		t.Fatalf("mirror client stopped with error: %v", err)
	}
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		nil,
		protocol.ProxyTypeTCP,
		1,
	)
	rejoined := startClient(
		"mirror-client",
		mirrorToken,
		uint16(mirrorListener.Addr().(*net.TCPAddr).Port),
	)
	waitForMirrorMembers(
		t,
		serverService,
		serverErrors,
		clients[0].errors,
		rejoined.errors,
		protocol.ProxyTypeTCP,
		2,
	)
	select {
	case connected := <-mirrorConnected:
		if connected != 1 {
			t.Fatalf("unexpected rejoined mirror connection %d", connected)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rejoined mirror client did not receive a live data link")
	}
	rejoinPayload := mirrorPayloads[1]
	exchangeRecoveryTCP(t, visitor, mirrorReady[1], 0)
	if err := visitor.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := visitor.Write(rejoinPayload); err != nil {
		t.Fatal(err)
	}
	response = make([]byte, len(rejoinPayload))
	if err := readResponse(response); err != nil {
		t.Fatal(err)
	}
	if string(response) != string(rejoinPayload) {
		t.Fatalf("unexpected primary response after mirror rejoin %q", response)
	}
	select {
	case mirrored := <-mirrorReceived:
		if string(mirrored) != string(rejoinPayload) {
			t.Fatalf("rejoined mirror received %q", mirrored)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("rejoined mirror client did not receive live visitor payload")
	}
	visitor.Close()

	clients[0].cancel()
	rejoined.cancel()
	for _, running := range []runningMirrorClient{clients[0], rejoined} {
		if err := waitServiceResult(running.errors); err != nil {
			t.Fatalf("client stopped with error: %v", err)
		}
	}
	cancelServer()
	if err := waitServiceResult(serverErrors); err != nil {
		t.Fatalf("server stopped with error: %v", err)
	}
}

func TestTCPMultiModeAuthenticationEndToEnd(t *testing.T) {
	echoListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoListener.Close()
	echoAddress := echoListener.Addr().(*net.TCPAddr)
	echoContext, cancelEcho := context.WithCancel(context.Background())
	defer cancelEcho()
	go runEchoServer(echoContext, echoListener)

	serverAddress := reserveTCPAddress(t)
	sharedProxyAddress := reserveTCPAddress(t)
	governedProxyAddress := reserveTCPAddress(t)
	managedProxyAddress := reserveTCPAddress(t)
	sharedToken := "shared-token-with-at-least-32-random-bytes"
	governedToken := "governed-token-with-at-least-32-random-bytes"
	managedToken := "managed-token-with-at-least-32-random-bytes"

	serverConfiguration := config.DefaultServer()
	serverConfiguration.Transport.ListenAddress = serverAddress.String()
	serverConfiguration.Proxies.BindIP = "127.0.0.1"
	serverConfiguration.Authentication.SharedToken = &sharedToken
	serverConfiguration.GovernedClients = map[string]config.GovernedClientConfig{
		"governed-authority": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "governed-authority", Token: governedToken},
			Permissions: config.GovernedPermissions{
				Proxies: config.GovernedProxyPermissions{
					TCP: &config.ProxyPermission{PortRanges: []config.PortRange{{
						Start: uint16(governedProxyAddress.Port),
						End:   uint16(governedProxyAddress.Port),
					}}},
					Limits: config.ProxyPermissionLimits{MaxTotal: 1},
				},
			},
		},
	}
	serverConfiguration.ManagedClients = map[string]config.ManagedClientConfig{
		"managed-authority": {
			Authentication: config.ClientAuthenticationConfig{ClientID: "managed-authority", Token: managedToken},
			Configuration: config.ManagedConfiguration{
				Revision: 1,
				Proxies: []config.ProxyConfig{{
					Name:   "managed-echo",
					Type:   "tcp",
					Local:  config.EndpointConfig{IP: "127.0.0.1", Port: uint16(echoAddress.Port)},
					Public: config.ProxyPublicConfig{Port: uint16(managedProxyAddress.Port)},
				}},
			},
		},
	}

	serverContext, cancelServer := context.WithCancel(context.Background())
	serverErrors := make(chan error, 1)
	serverService := NewService(logging.New("test-multi-mode-server"), serverConfiguration)
	go func() {
		serverErrors <- serverService.Run(serverContext)
	}()

	type runningClient struct {
		cancel context.CancelFunc
		errors chan error
	}
	startClient := func(configuration config.ClientConfig) runningClient {
		clientContext, cancel := context.WithCancel(context.Background())
		errors := make(chan error, 1)
		service := client.NewService(logging.New("test-multi-mode-client"), configuration)
		go func() {
			errors <- service.Run(clientContext)
		}()
		return runningClient{cancel: cancel, errors: errors}
	}
	clientConfiguration := func(
		clientID string,
		token string,
		proxies []config.ProxyConfig,
	) config.ClientConfig {
		configuration := config.DefaultClient()
		configuration.Authentication.ClientID = clientID
		configuration.Transport.ServerAddress = serverAddress.String()
		configuration.Authentication.Token = token
		configuration.Proxies = proxies
		return configuration
	}

	clients := []runningClient{
		startClient(clientConfiguration(
			"shared-instance",
			sharedToken,
			[]config.ProxyConfig{{
				Name:   "shared-echo",
				Type:   "tcp",
				Local:  config.EndpointConfig{IP: "127.0.0.1", Port: uint16(echoAddress.Port)},
				Public: config.ProxyPublicConfig{Port: uint16(sharedProxyAddress.Port)},
			}},
		)),
		startClient(clientConfiguration(
			"governed-authority",
			governedToken,
			[]config.ProxyConfig{{
				Name:   "governed-echo",
				Type:   "tcp",
				Local:  config.EndpointConfig{IP: "127.0.0.1", Port: uint16(echoAddress.Port)},
				Public: config.ProxyPublicConfig{Port: uint16(governedProxyAddress.Port)},
			}},
		)),
		startClient(clientConfiguration(
			"managed-authority",
			managedToken,
			nil,
		)),
	}

	for name, address := range map[string]string{
		"shared":   sharedProxyAddress.String(),
		"governed": governedProxyAddress.String(),
		"managed":  managedProxyAddress.String(),
	} {
		connection := dialWithRetry(t, address, 10*time.Second)
		message := []byte("multi-mode-" + name)
		if _, err := connection.Write(message); err != nil {
			connection.Close()
			t.Fatal(err)
		}
		response := make([]byte, len(message))
		if _, err := io.ReadFull(connection, response); err != nil {
			connection.Close()
			t.Fatal(err)
		}
		connection.Close()
		if string(response) != string(message) {
			t.Fatalf("%s proxy returned %q", name, response)
		}
	}

	for _, running := range clients {
		running.cancel()
	}
	for _, running := range clients {
		if err := waitServiceResult(running.errors); err != nil {
			t.Fatalf("client stopped with error: %v", err)
		}
	}
	cancelServer()
	if err := waitServiceResult(serverErrors); err != nil {
		t.Fatalf("server stopped with error: %v", err)
	}
}

func reserveTCPAddress(t testing.TB) *net.TCPAddr {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().(*net.TCPAddr)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return address
}

func waitForMirrorMembers(
	t *testing.T,
	service *Service,
	serverErrors <-chan error,
	primaryErrors <-chan error,
	mirrorErrors <-chan error,
	proxyType protocol.ProxyType,
	expected int,
) {
	t.Helper()
	deadline := time.NewTimer(20 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if service.ready.Load() {
			stats := service.proxyRegistry.SnapshotStats()
			members := stats.TCPMirrorMembers
			if proxyType == protocol.ProxyTypeUDP {
				members = stats.UDPMirrorMembers
			}
			if members == expected {
				return
			}
		}
		select {
		case err := <-serverErrors:
			t.Fatalf("server stopped before %s mirror members became ready: %v", proxyType, err)
		case err := <-primaryErrors:
			t.Fatalf("primary client stopped before %s mirror members became ready: %v", proxyType, err)
		case err := <-mirrorErrors:
			t.Fatalf("mirror client stopped before %s mirror members became ready: %v", proxyType, err)
		case <-deadline.C:
			t.Fatalf("%s mirror members did not become ready", proxyType)
		case <-ticker.C:
		}
	}
}

func dialWithRetry(t testing.TB, address string, timeout time.Duration) net.Conn {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for {
		connection, err := net.DialTimeout("tcp", address, 200*time.Millisecond)
		if err == nil {
			return connection
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s: %v", address, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func runEchoServer(ctx context.Context, listener net.Listener) {
	stopContextClose := context.AfterFunc(ctx, func() {
		listener.Close()
	})
	defer stopContextClose()

	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
		go func() {
			defer connection.Close()
			_, _ = io.Copy(connection, connection)
		}()
	}
}
