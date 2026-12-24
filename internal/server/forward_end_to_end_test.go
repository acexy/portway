package server

import (
	"context"
	"net"
	"testing"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
)

func TestTCPForwardEndToEnd(t *testing.T) {
	runTransportCases(t, runTCPForwardEndToEnd)
}

func runTCPForwardEndToEnd(t *testing.T, serverConfiguration config.ServerConfig, clientConfiguration config.ClientConfig) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetContext, cancelTarget := context.WithCancel(context.Background())
	defer cancelTarget()
	go runEchoServer(targetContext, target)

	listenAddress := reserveTCPAddress(t)
	serverConfiguration.Forwards = loopbackForwardPolicy()
	clientConfiguration.Authentication.ClientID = "tcp-forward-client"
	clientConfiguration.Forwards = []config.ForwardConfig{{
		Name: "server-echo", Type: protocol.ForwardTypeTCP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(listenAddress.Port)},
		Target: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(target.Addr().(*net.TCPAddr).Port)},
	}}

	startTestServices(t, serverConfiguration, clientConfiguration)
	requireTCPEcho(t, listenAddress.String())
}

func TestUDPForwardEndToEnd(t *testing.T) {
	runTransportCases(t, runUDPForwardEndToEnd)
}

func runUDPForwardEndToEnd(t *testing.T, serverConfiguration config.ServerConfig, clientConfiguration config.ClientConfig) {
	target, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetContext, cancelTarget := context.WithCancel(context.Background())
	defer cancelTarget()
	go runUDPEchoServer(targetContext, target)

	listenAddress := reserveUDPAddress(t)
	serverConfiguration.Forwards = loopbackForwardPolicy()
	clientConfiguration.Authentication.ClientID = "udp-forward-client"
	clientConfiguration.Forwards = []config.ForwardConfig{{
		Name: "server-dns", Type: protocol.ForwardTypeUDP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(listenAddress.Port)},
		Target: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(target.LocalAddr().(*net.UDPAddr).Port)},
	}}

	startTestServices(t, serverConfiguration, clientConfiguration)
	requireUDPEcho(t, listenAddress)
}

func TestTCPForwardGovernedEndToEnd(t *testing.T) {
	runRestrictedTCPForwardEndToEnd(t, protocol.ManagementModeGoverned)
}

func TestTCPForwardManagedEndToEnd(t *testing.T) {
	runRestrictedTCPForwardEndToEnd(t, protocol.ManagementModeManaged)
}

func runRestrictedTCPForwardEndToEnd(t *testing.T, mode protocol.ManagementMode) {
	t.Helper()
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	targetContext, cancelTarget := context.WithCancel(context.Background())
	defer cancelTarget()
	go runEchoServer(targetContext, target)
	serverAddress := reserveTCPAddress(t)
	listenAddress := reserveTCPAddress(t)
	token := "restricted-forward-token-with-at-least-32-bytes"
	forward := config.ForwardConfig{
		Name: "restricted-echo", Type: protocol.ForwardTypeTCP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(listenAddress.Port)},
		Target: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(target.Addr().(*net.TCPAddr).Port)},
	}
	serverConfiguration := config.DefaultServer()
	serverConfiguration.Transport.ListenAddress = serverAddress.String()
	serverConfiguration.Authentication.SharedToken = nil
	serverConfiguration.Forwards = loopbackForwardPolicy()
	clientConfiguration := config.DefaultClient()
	clientConfiguration.Authentication.ClientID = "restricted-forward-client"
	clientConfiguration.Transport.ServerAddress = serverAddress.String()
	clientConfiguration.Authentication.Token = token
	if mode == protocol.ManagementModeGoverned {
		serverConfiguration.GovernedClients = map[string]config.GovernedClientConfig{
			clientConfiguration.Authentication.ClientID: {
				Authentication: config.ClientAuthenticationConfig{
					ClientID: clientConfiguration.Authentication.ClientID, Token: token,
				},
				Permissions: config.GovernedPermissions{
					Proxies: config.GovernedProxyPermissions{Limits: config.DefaultProxyPermissionLimits()},
					Forwards: config.GovernedForwardPermissions{
						Rules:  loopbackForwardPolicy().Rules,
						Limits: config.DefaultForwardPermissionLimits(),
					},
				},
			},
		}
		clientConfiguration.Forwards = []config.ForwardConfig{forward}
	} else {
		serverConfiguration.ManagedClients = map[string]config.ManagedClientConfig{
			clientConfiguration.Authentication.ClientID: {
				Authentication: config.ClientAuthenticationConfig{
					ClientID: clientConfiguration.Authentication.ClientID, Token: token,
				},
				Permissions:   config.ManagedPermissions{Forwards: config.ForwardRules{Rules: loopbackForwardPolicy().Rules}},
				Configuration: config.ManagedConfiguration{Revision: 1, Proxies: []config.ProxyConfig{}, Forwards: []config.ForwardConfig{forward}},
			},
		}
	}
	startTestServices(t, serverConfiguration, clientConfiguration)
	requireTCPEcho(t, listenAddress.String())
}

func loopbackForwardPolicy() config.ForwardServerConfig {
	ports := []config.PortRange{{Start: 1, End: 65535}}
	return config.ForwardServerConfig{Enabled: true, Rules: []config.ForwardIPRule{{
		IPRange: "127.0.0.1/32",
		TCP:     config.ForwardPortPermission{PortRanges: ports},
		UDP:     config.ForwardPortPermission{PortRanges: ports},
	}}}
}
