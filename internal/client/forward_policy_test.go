package client

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func TestForwardManagerKeepsDormantConfigurationAndRestoresListener(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().(*net.TCPAddr)
	probe.Close()

	configuration := config.ForwardConfig{
		Name: "database", Type: protocol.ForwardTypeTCP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(address.Port)},
		Target: config.EndpointConfig{IP: "127.0.0.1", Port: 5432},
	}
	manager := newForwardManager(
		context.Background(), logging.New("test"), "client", "session", nil, nil,
		[]config.ForwardConfig{configuration},
	)
	defer manager.close()
	if err := manager.applyBindings([]protocol.ForwardResult{{
		Name: configuration.Name, Type: configuration.Type, BindingID: "binding", Active: false,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := manager.start(); err != nil {
		t.Fatal(err)
	}
	assertTCPAddressAvailable(t, address.String())

	if err := manager.activate(protocol.ForwardBindingActivated{
		Name: configuration.Name, Type: configuration.Type, BindingID: "binding", Generation: 2,
	}); err != nil {
		t.Fatal(err)
	}
	assertTCPAddressUnavailable(t, address.String())

	manager.revoke(protocol.ForwardBindingRevoked{
		Name: configuration.Name, Type: configuration.Type, BindingID: "binding", Generation: 3,
	})
	assertTCPAddressAvailable(t, address.String())

	activation := protocol.ForwardBindingActivated{Name: configuration.Name, Type: configuration.Type, BindingID: "other", Generation: 4}
	if err := manager.activate(activation); err == nil {
		t.Fatal("policy update replaced the registered binding")
	}
	activation.BindingID = "binding"
	if err := manager.activate(activation); err != nil {
		t.Fatal(err)
	}
	assertTCPAddressUnavailable(t, address.String())
}

func TestForwardManagerRejectsMissingUDPServerLimits(t *testing.T) {
	configuration := config.ForwardConfig{
		Name: "dns", Type: protocol.ForwardTypeUDP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: 1053},
		Target: config.EndpointConfig{IP: "127.0.0.1", Port: 53},
	}
	manager := newForwardManager(
		context.Background(), logging.New("test"), "client", "session", nil, nil,
		[]config.ForwardConfig{configuration},
	)
	defer manager.close()
	if err := manager.applyBindings([]protocol.ForwardResult{{
		Name: configuration.Name, Type: configuration.Type, BindingID: "binding", Active: true,
	}}); err == nil {
		t.Fatal("UDP Forward binding without server limits was accepted")
	}
}

func TestReplaceManagedForwardRuntimeRebindsUnchangedAddress(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := probe.Addr().(*net.TCPAddr)
	probe.Close()
	configuration := config.ForwardConfig{
		Name: "database", Type: protocol.ForwardTypeTCP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: uint16(address.Port)},
		Target: config.EndpointConfig{IP: "127.0.0.1", Port: 5432},
	}
	current := newForwardManager(
		context.Background(), logging.New("test"), "client", "session", nil, nil,
		[]config.ForwardConfig{configuration},
	)
	if err := current.applyBindings([]protocol.ForwardResult{{
		Name: configuration.Name, Type: configuration.Type,
		BindingID: "old-binding", Active: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := current.start(); err != nil {
		t.Fatal(err)
	}
	candidate := newForwardManager(
		context.Background(), logging.New("test"), "client", "session", nil, nil,
		[]config.ForwardConfig{configuration},
	)
	next, err := replaceManagedForwardRuntime(
		current,
		candidate,
		[]protocol.ForwardResult{{
			Name: configuration.Name, Type: configuration.Type,
			BindingID: "new-binding", Active: true,
		}},
	)
	if err != nil {
		candidate.close()
		t.Fatal(err)
	}
	defer next.close()
	assertTCPAddressUnavailable(t, address.String())
}

func TestReplaceManagedForwardRuntimeKeepsCurrentOnInvalidCandidate(t *testing.T) {
	current := newForwardManager(
		context.Background(), logging.New("test"), "client", "session", nil, nil, nil,
	)
	defer current.close()
	candidate := newForwardManager(
		context.Background(), logging.New("test"), "client", "session", nil, nil,
		[]config.ForwardConfig{{
			Name: "database", Type: protocol.ForwardTypeTCP,
			Listen: config.EndpointConfig{IP: "127.0.0.1", Port: 20000},
			Target: config.EndpointConfig{IP: "127.0.0.1", Port: 5432},
		}},
	)
	defer candidate.close()
	next, err := replaceManagedForwardRuntime(current, candidate, nil)
	if err == nil {
		t.Fatal("invalid candidate Forward generation was accepted")
	}
	if next != current {
		t.Fatal("invalid candidate replaced the current Forward generation")
	}
}

func assertTCPAddressAvailable(t *testing.T, address string) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatalf("address %s is unavailable: %v", address, err)
	}
	listener.Close()
}

func assertTCPAddressUnavailable(t *testing.T, address string) {
	t.Helper()
	listener, err := net.Listen("tcp", address)
	if err == nil {
		listener.Close()
		t.Fatalf("address %s remained available", address)
	}
}

func TestManagedForwardBindingFailureRetriesAfterPortRelease(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	port := uint16(occupied.Addr().(*net.TCPAddr).Port)
	configuration := config.ForwardConfig{Name: "database", Type: protocol.ForwardTypeTCP,
		Listen: config.EndpointConfig{IP: "127.0.0.1", Port: port}, Target: config.EndpointConfig{IP: "127.0.0.1", Port: 5432}}
	create := func() *forwardManager {
		runtime := newForwardManager(context.Background(), logging.New("test"), "client", "session", nil, nil, []config.ForwardConfig{configuration})
		return runtime
	}
	bindings := []protocol.ForwardResult{{Name: "database", Type: protocol.ForwardTypeTCP, BindingID: "binding", Active: true}}
	candidate := create()
	next, err := replaceManagedForwardRuntime(nil, candidate, bindings)
	if err == nil || transport.IsPermanent(err) || next != nil {
		t.Fatalf("expected retryable binding failure, got %v", err)
	}
	if candidate.context.Err() == nil {
		t.Fatal("failed candidate was not closed")
	}
	occupied.Close()
	next, err = replaceManagedForwardRuntime(nil, create(), bindings)
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	assertTCPAddressUnavailable(t, net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
}
