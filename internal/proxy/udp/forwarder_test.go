package udp

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestForwardLocalWriteTimeoutReleasesBothDirections(t *testing.T) {
	stream, streamPeer := net.Pipe()
	local, localPeer := net.Pipe()
	defer streamPeer.Close()
	defer localPeer.Close()
	result := make(chan error, 1)
	go func() {
		result <- Forward(context.Background(), stream, local, 1024, 20*time.Millisecond)
	}()
	if err := WriteDatagram(streamPeer, []byte("blocked local service"), 1024); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		var timeout net.Error
		if !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("expected local write timeout, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked local UDP write did not release forwarding")
	}
}

func TestForwardCancellationReleasesBlockedConnections(t *testing.T) {
	stream, streamPeer := net.Pipe()
	local, localPeer := net.Pipe()
	defer streamPeer.Close()
	defer localPeer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		result <- Forward(ctx, stream, local, 65507, time.Second)
	}()
	cancel()
	select {
	case <-result:
	case <-time.After(time.Second):
		t.Fatal("UDP forwarding remained blocked after cancellation")
	}
	if _, err := stream.Write([]byte("closed")); err == nil {
		t.Fatal("stream remained writable after forwarding stopped")
	}
	if _, err := local.Write([]byte("closed")); err == nil {
		t.Fatal("local connection remained writable after forwarding stopped")
	}
}

func TestForwardIdleTimeoutTracksBothDirections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stream, remote := net.Pipe()
		local, target := net.Pipe()
		defer remote.Close()
		defer target.Close()
		done := make(chan error, 1)
		go func() {
			done <- ForwardWithIdleTimeout(t.Context(), stream, local, 64, time.Second, time.Minute)
		}()
		for _, upstream := range []bool{true, false} {
			time.Sleep(45 * time.Second)
			sent := make(chan error, 1)
			if upstream {
				go func() { sent <- WriteDatagram(remote, []byte("a"), 64) }()
				if _, err := target.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			} else {
				go func() { _, err := target.Write([]byte("b")); sent <- err }()
				if _, err := ReadDatagram(remote, 64); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		time.Sleep(59 * time.Second)
		select {
		case <-done:
			t.Fatal("active association expired early")
		default:
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected idle error: %v", err)
			}
		default:
			t.Fatal("idle association retained its sockets")
		}
	})
}

type truncatedDatagramConn struct {
	net.Conn
	truncated bool
}

func (local *truncatedDatagramConn) Read(buffer []byte) (int, error) {
	if !local.truncated {
		local.truncated = true
		return len(buffer), errors.New("datagram truncated")
	}
	return local.Conn.Read(buffer)
}

func TestForwardDropsTruncatedReadAndContinues(t *testing.T) {
	stream, remote := net.Pipe()
	local, target := net.Pipe()
	defer remote.Close()
	defer target.Close()
	if err := remote.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- Forward(t.Context(), stream, &truncatedDatagramConn{Conn: local}, 64, time.Second)
	}()
	go func() { _, _ = target.Write([]byte("valid")) }()
	payload, err := ReadDatagram(remote, 64)
	if err != nil || string(payload) != "valid" {
		t.Fatalf("valid packet after truncation: %q, %v", payload, err)
	}
	target.Close()
	<-done
}
