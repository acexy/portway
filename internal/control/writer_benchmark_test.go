package control

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/acexy/portway/internal/protocol"
)

func BenchmarkUrgentControlWrite(b *testing.B) {
	b.Run("WithoutContention", func(b *testing.B) {
		for b.Loop() {
			connection, peer := net.Pipe()
			writer := NewWriter(connection)
			readResult := make(chan error, 1)
			go func() {
				_, err := protocol.ReadControl(peer)
				readResult <- err
			}()
			if err := writer.Write(protocol.MessageOpenLink, benchmarkOpenLink()); err != nil {
				b.Fatal(err)
			}
			if err := <-readResult; err != nil {
				b.Fatal(err)
			}
			connection.Close()
			peer.Close()
		}
	})

	b.Run("Behind800KiBFrame", func(b *testing.B) {
		payload := benchmarkLargePayload()
		for b.Loop() {
			writer, peer, largeResult := startBlockedFrame(b, payload)
			readResult := make(chan error, 1)
			go func() {
				for range 2 {
					if _, err := protocol.ReadControl(peer); err != nil {
						readResult <- err
						return
					}
				}
				readResult <- nil
			}()
			err := writer.Write(protocol.MessageOpenLink, benchmarkOpenLink())
			writer.Close()
			if err := errors.Join(err, <-largeResult, <-readResult, peer.Close()); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func benchmarkLargePayload() json.RawMessage {
	return json.RawMessage(`{"padding":"` + strings.Repeat("x", 800*1024) + `"}`)
}

// Wait for a blocked write, but also surface encoding failures before the first byte.
func startBlockedFrame(b *testing.B, payload json.RawMessage) (*Writer, net.Conn, <-chan error) {
	local, peer := net.Pipe()
	observed := &firstWriteObserver{Conn: local, started: make(chan struct{})}
	writer := NewWriter(observed)
	result := make(chan error, 1)
	go func() {
		result <- writer.Write("benchmark_frame", payload)
	}()
	select {
	case <-observed.started:
	case err := <-result:
		local.Close()
		peer.Close()
		b.Fatalf("large frame finished before first write: %v", err)
	}
	return writer, peer, result
}

type firstWriteObserver struct {
	net.Conn
	once    sync.Once
	started chan struct{}
}

func (observer *firstWriteObserver) Write(data []byte) (int, error) {
	observer.once.Do(func() { close(observer.started) })
	return observer.Conn.Write(data)
}

func BenchmarkControlWriterSteadyState(b *testing.B) {
	connection, peer := net.Pipe()
	finished := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, peer)
		close(finished)
	}()
	b.Cleanup(func() {
		connection.Close()
		peer.Close()
		<-finished
	})
	writer := NewWriter(connection)
	payload := benchmarkOpenLink()
	b.ReportAllocs()
	for b.Loop() {
		if err := writer.Write(protocol.MessageOpenLink, payload); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkOpenLink() protocol.OpenLink {
	return protocol.OpenLink{
		LinkID: "benchmark-link", ProxyName: "benchmark-proxy",
		ProxyType: protocol.ProxyTypeTCP, BindingID: "benchmark-binding",
		Ticket: "benchmark-ticket", ExpiresAtUnixMS: 1,
	}
}

func BenchmarkControlStages(b *testing.B) {
	payload := benchmarkOpenLink()
	frame, err := protocol.EncodeControl(protocol.MessageOpenLink, "", payload)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Encode", func(b *testing.B) {
		for b.Loop() {
			if _, err := protocol.EncodeControl(protocol.MessageOpenLink, "", payload); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("WriteEncoded", func(b *testing.B) {
		for b.Loop() {
			if err := frame.Write(io.Discard); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Admission", func(b *testing.B) {
		writer := NewWriter(io.Discard)
		deadline := time.Now().Add(time.Hour)
		for b.Loop() {
			if !enterBefore(writer.ordinary, deadline) || !enterBefore(writer.gate, deadline) {
				b.Fatal("admission failed")
			}
			<-writer.gate
			<-writer.ordinary
		}
	})
	b.Run("NewWriter", func(b *testing.B) {
		for b.Loop() {
			NewWriter(io.Discard)
		}
	})
}

// Time Ping separately from the ordinary frame's encoding and pipe setup.
func BenchmarkHeartbeatBehindFrame(b *testing.B) {
	payload := benchmarkLargePayload()
	var elapsed time.Duration
	for b.Loop() {
		writer, remote, sent := startBlockedFrame(b, payload)
		drained := make(chan error, 1)
		start := time.Now()
		go func() {
			_, err := io.Copy(io.Discard, remote)
			drained <- err
		}()
		err := writer.Write(protocol.MessagePing, protocol.Heartbeat{Sequence: 1})
		elapsed += time.Since(start)
		writer.Close()
		if err := errors.Join(err, <-sent, <-drained, remote.Close()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(elapsed.Nanoseconds())/float64(b.N), "ns/ping")
}
