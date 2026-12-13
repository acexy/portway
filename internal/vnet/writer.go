package vnet

import (
	"context"
	"errors"
	"net"
	"os"
	"time"
)

// PacketWriter serializes records with a deadline covering both admission and I/O.
type PacketWriter struct {
	context    context.Context
	connection net.Conn
	gate       chan struct{}
	frame      []byte
	timeout    time.Duration
}

func NewPacketWriter(ctx context.Context, connection net.Conn, mtu uint16, timeout time.Duration) *PacketWriter {
	return &PacketWriter{
		context: ctx, connection: connection, gate: make(chan struct{}, 1),
		frame: make([]byte, packetFrameHeaderSize+int(mtu)), timeout: timeout,
	}
}

func (writer *PacketWriter) Send(packet []byte) (result error) {
	return writer.SendUntil(packet, time.Now().Add(writer.timeout))
}

// SendUntil includes the caller's queue residence in the write budget.
func (writer *PacketWriter) SendUntil(packet []byte, deadline time.Time) (result error) {
	defer func() {
		if result != nil {
			// A partial record cannot be retried on this byte stream.
			_ = writer.connection.Close()
		}
	}()
	select {
	case writer.gate <- struct{}{}:
	default:
		// The uncontended packet path does not allocate a timer.
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-writer.context.Done():
			return writer.context.Err()
		case <-timer.C:
			return os.ErrDeadlineExceeded
		case writer.gate <- struct{}{}:
		}
	}
	defer func() { <-writer.gate }()
	if err := writer.context.Err(); err != nil {
		return err
	}
	if !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	if err := writer.connection.SetWriteDeadline(deadline); err != nil {
		return err
	}
	err := writePacketFrame(writer.connection, packet, writer.frame)
	return errors.Join(err, writer.connection.SetWriteDeadline(time.Time{}))
}
