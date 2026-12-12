package vnet

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

type frameRecordingConnection struct {
	net.Conn
	output bytes.Buffer
	writes int
	limit  int
}

func (connection *frameRecordingConnection) Write(data []byte) (int, error) {
	connection.writes++
	return connection.output.Write(data[:min(len(data), connection.limit)])
}

func TestPacketWriterCoalescesAndResumesShortWrites(t *testing.T) {
	for _, limit := range []int{1284, 3} {
		local, peer := net.Pipe()
		connection := &frameRecordingConnection{Conn: local, limit: limit}
		writer := NewPacketWriter(t.Context(), connection, 1280, time.Second)
		for _, payload := range [][]byte{bytes.Repeat([]byte{1}, 1280), {2}} {
			if err := writer.Send(payload); err != nil {
				t.Fatal(err)
			}
			got, err := ReadPacket(&connection.output, 1280)
			if err != nil || !bytes.Equal(got, payload) || connection.output.Len() != 0 {
				t.Fatalf("invalid packet after buffer reuse: %v", err)
			}
		}
		if limit == 1284 && connection.writes != 2 {
			t.Fatalf("expected one write per frame, got %d", connection.writes)
		}
		local.Close()
		peer.Close()
	}
}

func TestPacketWriterBoundsQueueWait(t *testing.T) {
	connection, peer := net.Pipe()
	defer connection.Close()
	defer peer.Close()
	writer := NewPacketWriter(context.Background(), connection, 1280, 20*time.Millisecond)
	writer.gate <- struct{}{}
	result := make(chan error, 1)
	go func() { result <- writer.Send([]byte{1}) }()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("queue timeout = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write queue exceeded its deadline")
	}
	if _, err := peer.Read(make([]byte, 1)); err == nil {
		t.Fatal("failed writer left its stream open")
	}
}

func TestPacketWriterCancelsQueueWait(t *testing.T) {
	connection, peer := net.Pipe()
	defer connection.Close()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	writer := NewPacketWriter(ctx, connection, 1280, time.Hour)
	writer.gate <- struct{}{}
	cancel()
	if err := writer.Send([]byte{1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel queued write = %v", err)
	}
}
