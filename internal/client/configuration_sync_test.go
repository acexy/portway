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

func TestConfigurationRejectionRetryPolicy(t *testing.T) {
	for _, test := range []struct {
		name          string
		code          protocol.ConfigurationErrorCode
		retryable     bool
		protocolError bool
	}{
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
