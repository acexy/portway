package token

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/acexy/portway/internal/protocol"
)

func BenchmarkTokenHandshake(b *testing.B) {
	const token = "benchmark-token-with-at-least-32-random-bytes"
	credentials := testAuthenticationStore(b, token)
	type handshakeResult struct {
		connection *secureConnection
		err        error
	}
	serverResults := make(chan handshakeResult, 1)
	b.ReportAllocs()
	for b.Loop() {
		clientRaw, serverRaw := net.Pipe()
		go func() {
			connection, _, _, err := serverTokenHandshake(
				context.Background(),
				serverRaw,
				credentials,
				nil,
			)
			serverResults <- handshakeResult{connection: connection, err: err}
		}()
		clientConnection, err := clientTokenHandshake(
			context.Background(),
			clientRaw,
			token,
			protocol.RoleData,
		)
		if err != nil {
			clientRaw.Close()
			serverRaw.Close()
			b.Fatal(err)
		}
		serverResult := <-serverResults
		if serverResult.err != nil {
			clientConnection.Close()
			b.Fatal(serverResult.err)
		}
		clientConnection.Close()
		serverResult.connection.Close()
	}
}

func BenchmarkSecureRecordRoundTrip(b *testing.B) {
	for _, payloadSize := range []int{1024, 32 * 1024, maxRecordPlaintext} {
		b.Run(payloadSizeName(payloadSize), func(b *testing.B) {
			clientRaw, serverRaw := net.Pipe()
			client, err := newSecureConnection(
				clientRaw,
				bytes.Repeat([]byte{1}, 32),
				bytes.Repeat([]byte{2}, 32),
			)
			if err != nil {
				b.Fatal(err)
			}
			server, err := newSecureConnection(
				serverRaw,
				bytes.Repeat([]byte{2}, 32),
				bytes.Repeat([]byte{1}, 32),
			)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() {
				client.Close()
				server.Close()
			})

			echoErrors := make(chan error, 1)
			go func() {
				_, copyErr := io.Copy(server, server)
				echoErrors <- copyErr
			}()

			payload := bytes.Repeat([]byte("p"), payloadSize)
			response := make([]byte, payloadSize)
			b.ReportAllocs()
			b.SetBytes(int64(payloadSize * 2))
			b.ResetTimer()
			for b.Loop() {
				if _, err := client.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(client, response); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			client.Close()
			server.Close()
			<-echoErrors
		})
	}
}

func payloadSizeName(size int) string {
	switch size {
	case 1024:
		return "1KiB"
	case 32 * 1024:
		return "32KiB"
	case 64 * 1024:
		return "64KiB"
	default:
		return "payload"
	}
}

// Measure retained heap per endpoint, including the in-memory pipe. No worker
// is left running at a snapshot, and the last sample drops every endpoint.
func BenchmarkSecureConnectionRetention(b *testing.B) {
	const count = 1000
	heap := func() int64 {
		runtime.GC()
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	var idle, small, large, reduced, released int64
	payload := make([]byte, maxRecordPlaintext)
	response := make([]byte, len(payload))
	for b.Loop() {
		base := heap()
		connections := make([]*secureConnection, count)
		for index := 0; index < count; index += 2 {
			left, right := net.Pipe()
			for offset, raw := range []net.Conn{left, right} {
				readKey := bytes.Repeat([]byte{byte(offset + 1)}, 32)
				writeKey := bytes.Repeat([]byte{byte(2 - offset)}, 32)
				connection, err := newSecureConnection(raw, readKey, writeKey)
				if err != nil {
					b.Fatal(err)
				}
				connections[index+offset] = connection
			}
		}
		idle += heap() - base
		exchange := func(size int) {
			for index, writer := range connections {
				written := make(chan error, 1)
				go func() {
					_, err := writer.Write(payload[:size])
					written <- err
				}()
				if _, err := io.ReadFull(connections[index^1], response[:size]); err != nil {
					b.Fatal(err)
				}
				if err := <-written; err != nil {
					b.Fatal(err)
				}
			}
		}
		exchange(1024)
		small += heap() - base
		exchange(maxRecordPlaintext)
		large += heap() - base
		// Advance only the observation window between completed writes.
		// The policy's real timing is tested separately with synctest.
		exchange(1024)
		since := time.Now().Add(-smallRecordPeriod)
		for _, connection := range connections {
			connection.readUsage.since = since
			connection.writeUsage.since = since
		}
		for range smallRecordCount - 1 {
			exchange(1024)
		}
		reduced += heap() - base
		for _, connection := range connections {
			connection.Close()
		}
		clear(connections)
		released += heap() - base
	}
	total := float64(count * b.N)
	b.ReportMetric(float64(idle)/total, "B/idle")
	b.ReportMetric(float64(small)/total, "B/after1KiB")
	b.ReportMetric(float64(large)/total, "B/after64KiB")
	b.ReportMetric(float64(reduced)/total, "B/reduced")
	b.ReportMetric(float64(released)/total, "B/released")
}

// One large record followed by a configurable run of small records.
func BenchmarkRecordSizeChanges(b *testing.B) {
	for _, smallCount := range []int{1, 16, 128} {
		b.Run(fmt.Sprint(smallCount), func(b *testing.B) {
			local, remote := net.Pipe()
			defer remote.Close()
			defer local.Close()
			key := make([]byte, 32)
			writer, err := newSecureConnection(local, key, key)
			if err != nil {
				b.Fatal(err)
			}
			reader, err := newSecureConnection(remote, key, key)
			if err != nil {
				b.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := io.Copy(io.Discard, reader)
				done <- err
			}()
			payload := make([]byte, maxRecordPlaintext)
			b.SetBytes(int64(len(payload) + smallCount*1024))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := writer.Write(payload); err != nil {
					b.Fatal(err)
				}
				for range smallCount {
					if _, err := writer.Write(payload[:1024]); err != nil {
						b.Fatal(err)
					}
				}
			}
			writer.Close()
			if err := <-done; err != nil {
				b.Fatal(err)
			}
		})
	}
}
