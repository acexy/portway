package http

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/config"
)

func TestIdleTimeoutCallbackRechecksActivityAndClosedState(t *testing.T) {
	server, client := net.Pipe()
	defer client.Close()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(context.Canceled)
	connection := newIdleTimeoutConnection(server, time.Hour, cancel)
	defer connection.Close()
	// Simulate an old timer callback dispatched before a successful I/O refresh.
	connection.mutex.Lock()
	connection.deadline = time.Now().Add(-time.Second)
	connection.mutex.Unlock()
	connection.touch()
	connection.expire()
	connection.mutex.Lock()
	closed := connection.closed
	connection.mutex.Unlock()
	if closed {
		t.Fatal("stale timer callback closed an active connection")
	}
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	connection.mutex.Lock()
	connection.deadline = time.Now().Add(-time.Second)
	connection.mutex.Unlock()
	connection.expire()
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("expired connection remained open")
	}
	connection.touch()
	connection.expire()
	connection.mutex.Lock()
	defer connection.mutex.Unlock()
	if !connection.closed || context.Cause(ctx) != context.DeadlineExceeded {
		t.Fatal("late activity revived a closed connection")
	}
}

func TestUpgradeIdleTimeoutStartsAfterSwitch(t *testing.T) {
	for _, scenario := range []string{"rejected", "stalled_visitor", "stalled_backend", "suspended"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				configuration := config.DefaultServer().Proxies.HTTP.HTTPConfig
				if scenario != "suspended" {
					configuration.Timeouts.UpgradeIdleTimeout = time.Second
				}
				binding, cleanup := newTestBinding(t, configuration)
				defer cleanup()
				stream, backend := net.Pipe()
				defer backend.Close()
				binding.transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return stream, nil }
				visitor, peer := net.Pipe()
				defer peer.Close()
				defer visitor.Close()
				request := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
				request.Header.Set("Connection", "Upgrade")
				request.Header.Set("Upgrade", "test")
				recorder := httptest.NewRecorder()
				writer := &upgradeResponseWriter{recorder, visitor}
				done := make(chan struct{})
				go func() {
					defer close(done)
					binding.ServeHTTP(writer, request)
				}()
				if _, err := http.ReadRequest(bufio.NewReader(backend)); err != nil {
					t.Fatal(err)
				}
				time.Sleep(2 * time.Second)
				if scenario == "rejected" {
					if _, err := io.WriteString(backend, "HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n"); err != nil {
						t.Fatal(err)
					}
					time.Sleep(2 * time.Second)
					if _, err := io.WriteString(backend, "no"); err != nil {
						t.Fatal(err)
					}
					<-done
					if recorder.Code != http.StatusForbidden || recorder.Body.String() != "no" {
						t.Fatalf("rejected upgrade interrupted: %d %q", recorder.Code, recorder.Body.String())
					}
					return
				}
				if _, err := io.WriteString(backend, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: test\r\n\r\n"); err != nil {
					t.Fatal(err)
				}
				if response, err := http.ReadResponse(bufio.NewReader(peer), request); err != nil || response.StatusCode != 101 {
					t.Fatalf("delayed handshake failed: %v, %v", response, err)
				}
				for _, direction := range [][2]net.Conn{{backend, peer}, {peer, backend}, {backend, peer}} {
					time.Sleep(750 * time.Millisecond)
					if _, err := direction[0].Write([]byte{1}); err != nil {
						t.Fatal(err)
					}
					if _, err := io.ReadFull(direction[1], make([]byte, 1)); err != nil {
						t.Fatal(err)
					}
				}
				// Stop reading at one end. Both copies can now block on the
				// same socket, so closing only the opposite end is insufficient.
				sender := backend
				if scenario == "stalled_backend" {
					sender = peer
				}
				if _, err := sender.Write([]byte{2}); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if scenario == "suspended" {
					binding.Suspend()()
				} else {
					time.Sleep(2 * time.Second)
				}
				synctest.Wait()
				select {
				case <-done:
				default:
					t.Fatal("idle upgraded connection was not released")
				}
			})
		})
	}
}
