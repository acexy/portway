package udp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Forward exchanges framed datagrams between one Data Stream and one connected
// local UDP socket.
func Forward(
	ctx context.Context,
	stream net.Conn,
	local net.Conn,
	maxDatagramSize int,
	writeTimeout time.Duration,
) error {
	return ForwardWithIdleTimeout(ctx, stream, local, maxDatagramSize, writeTimeout, 0)
}

// ForwardWithIdleTimeout also bounds idle target sockets independently of the remote endpoint.
func ForwardWithIdleTimeout(ctx context.Context, stream, local net.Conn, maxDatagramSize int, writeTimeout, idleTimeout time.Duration) error {
	var activity sync.Mutex
	var lastActivity time.Time
	var expiry <-chan time.Time
	var timer *time.Timer
	if idleTimeout > 0 {
		lastActivity = time.Now()
		timer = time.NewTimer(idleTimeout)
		defer timer.Stop()
		expiry = timer.C
	}
	touch := func() {
		if timer != nil {
			activity.Lock()
			lastActivity = time.Now()
			activity.Unlock()
		}
	}
	stopContextClose := context.AfterFunc(ctx, func() {
		stream.Close()
		local.Close()
	})
	defer stopContextClose()
	defer stream.Close()
	defer local.Close()

	results := make(chan error, 2)
	go func() {
		reader := NewDatagramReader(stream, maxDatagramSize)
		for {
			payload, err := reader.Read()
			if err != nil {
				results <- err
				return
			}
			if err := local.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
				results <- err
				return
			}
			written, err := local.Write(payload)
			if err != nil {
				results <- err
				return
			}
			if written != len(payload) {
				results <- io.ErrShortWrite
				return
			}
			touch()
		}
	}()
	go func() {
		frameBuffer := make([]byte, frameHeaderSize+maxDatagramSize+1)
		buffer := frameBuffer[frameHeaderSize:]
		for {
			length, err := local.Read(buffer)
			// A truncated local datagram can carry both bytes and a read error.
			if length > maxDatagramSize {
				continue
			}
			if err != nil {
				results <- err
				return
			}
			if err := stream.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
				results <- err
				return
			}
			if err := writeDatagramBuffer(stream, buffer[:length], maxDatagramSize, frameBuffer); err != nil {
				results <- err
				return
			}
			touch()
		}
	}()

	var first error
wait:
	for {
		select {
		case first = <-results:
			break wait
		case <-expiry:
			activity.Lock()
			remaining := idleTimeout - time.Since(lastActivity)
			activity.Unlock()
			if remaining <= 0 {
				stream.Close()
				local.Close()
				return errors.Join(context.DeadlineExceeded, <-results, <-results)
			}
			timer.Reset(remaining)
		}
	}
	stream.Close()
	local.Close()
	second := <-results
	return errors.Join(first, second)
}
