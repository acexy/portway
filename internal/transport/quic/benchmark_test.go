package quic

import (
	"io"
	"testing"

	"github.com/acexy/portway/internal/protocol"
)

func BenchmarkQUICDataStreamLifecycle(b *testing.B) {
	ctx := b.Context()
	server, configuration := newTestServer(b, ctx, nil)
	session, err := newTestClient(b, configuration).Connect(ctx)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { session.Close() })
	controlInbound, err := server.Accept(ctx)
	if err != nil {
		b.Fatal(err)
	}
	if controlInbound.Role != protocol.RoleControl {
		b.Fatalf("unexpected control role %d", controlInbound.Role)
	}

	payload := []byte{1}
	b.ReportAllocs()
	b.SetBytes(1)
	b.ResetTimer()
	for b.Loop() {
		clientStream, err := session.OpenDataStream(ctx)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := clientStream.Write(payload); err != nil {
			clientStream.Close()
			b.Fatal(err)
		}
		if err := clientStream.CloseWrite(); err != nil {
			clientStream.Close()
			b.Fatal(err)
		}
		inbound, err := server.Accept(ctx)
		if err != nil {
			clientStream.Close()
			b.Fatal(err)
		}
		if inbound.Role != protocol.RoleData {
			inbound.Stream.Close()
			clientStream.Close()
			b.Fatalf("unexpected data role %d", inbound.Role)
		}
		received, err := io.ReadAll(inbound.Stream)
		inbound.Stream.Close()
		clientStream.Close()
		if err != nil {
			b.Fatal(err)
		}
		if len(received) != 1 || received[0] != payload[0] {
			b.Fatalf("unexpected stream payload %v", received)
		}
	}
}
