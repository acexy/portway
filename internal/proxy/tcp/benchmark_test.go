package tcp

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
)

// Unlike the steady-state benchmark, measure both copy tasks and teardown per Link.
func BenchmarkTCPForwardLifecycle(b *testing.B) {
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		visitor, left := newDuplexPipe()
		right, backend := newDuplexPipe()
		visitor.CloseWrite()
		backend.CloseWrite()
		_, err := Forward(ctx, left, right)
		visitor.Close()
		backend.Close()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTCPForward(b *testing.B) {
	for _, payloadSize := range []int{1024, 32 * 1024, 1024 * 1024} {
		b.Run(tcpPayloadSizeName(payloadSize), func(b *testing.B) {
			visitor, proxyLeft := net.Pipe()
			proxyRight, backend := net.Pipe()
			ctx, cancel := context.WithCancel(context.Background())
			forwardErrors := make(chan error, 1)
			go func() {
				_, err := Forward(ctx, proxyLeft, proxyRight)
				forwardErrors <- err
			}()
			echoErrors := make(chan error, 1)
			go func() {
				buffer := make([]byte, payloadSize)
				for {
					if _, err := io.ReadFull(backend, buffer); err != nil {
						echoErrors <- err
						return
					}
					if _, err := backend.Write(buffer); err != nil {
						echoErrors <- err
						return
					}
				}
			}()
			b.Cleanup(func() {
				cancel()
				visitor.Close()
				backend.Close()
				<-forwardErrors
				<-echoErrors
			})

			payload := bytes.Repeat([]byte("p"), payloadSize)
			response := make([]byte, payloadSize)
			b.ReportAllocs()
			b.SetBytes(int64(payloadSize * 2))
			b.ResetTimer()
			for b.Loop() {
				if _, err := visitor.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(visitor, response); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func tcpPayloadSizeName(size int) string {
	switch size {
	case 1024:
		return "1KiB"
	case 32 * 1024:
		return "32KiB"
	case 1024 * 1024:
		return "1MiB"
	default:
		return "payload"
	}
}
