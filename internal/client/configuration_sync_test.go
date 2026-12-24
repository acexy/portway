package client

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/transport"
)

func TestProxyResultsMatchCompleteDeclaration(t *testing.T) {
	declarations := []protocol.ProxyDeclaration{
		{Name: "web", Type: protocol.ProxyTypeHTTP, Domain: "web.example.com"},
		{Name: "tcp", Type: protocol.ProxyTypeTCP, RemotePort: 8080},
	}
	web := protocol.ProxyResult{Name: "web", Status: protocol.ProxyStatusActive, Domain: "web.example.com"}
	tcp := protocol.ProxyResult{Name: "tcp", Status: protocol.ProxyStatusUnchanged, RemotePort: 8080}
	if !matchesProxyResults(declarations, []protocol.ProxyResult{tcp, web}) {
		t.Fatal("valid result was rejected")
	}
	for _, results := range [][]protocol.ProxyResult{
		{web}, {web, web}, {web, tcp, tcp},
		{web, {Name: "tcp", Status: protocol.ProxyStatusActive, RemotePort: 8081}},
		{web, {Name: "tcp", RemotePort: 8080}},
		{tcp, {Name: "web", Status: protocol.ProxyStatusActive, Domain: "other.example.com"}},
	} {
		if matchesProxyResults(declarations, results) {
			t.Fatalf("inconsistent proxy results accepted: %+v", results)
		}
	}
}

func TestConfigurationRejectionRetryPolicy(t *testing.T) {
	for _, test := range []struct {
		name          string
		code          protocol.ConfigurationErrorCode
		retryable     bool
		protocolError bool
	}{
		{"no code", "", true, true},
		{"invalid code", "unknown\ncode", true, true},
		{"inactive", "session_inactive", true, false},
		{"port conflict", "port_conflict", false, false},
		{"incorrect permanent flag", "session_inactive", false, true},
		{"incorrect retry flag", "forward_target_not_allowed", true, true},
		{"unknown retryable", "unknown_code", true, false},
		{"unknown permanent", "unknown_code", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			client.SetDeadline(time.Now().Add(time.Second))
			go func() {
				request, err := protocol.ReadControl(server)
				if err == nil {
					_ = protocol.WriteControlWithRequestID(server, protocol.MessageSyncConfigurationResult,
						request.RequestID, protocol.SyncConfigurationResult{
							Revision: 1, Status: protocol.ConfigurationSyncStatusRejected,
							Error: &protocol.ConfigurationError{Code: test.code, Retryable: test.retryable},
						})
				}
			}()

			var service Service
			_, err := service.syncConfiguration(client, control.NewWriter(client))
			if test.protocolError {
				if !errors.Is(err, transport.ErrProtocol) {
					t.Fatalf("expected protocol error, got %v", err)
				}
				return
			}
			var rejection *configurationRegistrationError
			if !errors.As(err, &rejection) || rejection.code != test.code || rejection.retryable != test.retryable {
				t.Fatalf("unexpected rejection: %v", err)
			}
		})
	}
}
