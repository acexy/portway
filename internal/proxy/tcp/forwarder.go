// Package tcp implements TCP proxy stream forwarding.
package tcp

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
)

type writeHalfCloser interface {
	CloseWrite() error
}

// ForwardResult contains exact byte counts for both copy directions.
type ForwardResult struct {
	LeftToRightBytes int64
	RightToLeftBytes int64
}

const initialCopySize = 4 * 1024

// Limit speculative storage on short streams. Hide ReaderFrom during the
// prefix so a TCP socket cannot bypass the small buffer on its fallback path.
func copyStream(destination io.Writer, source io.Reader) (int64, error) {
	prefix := &io.LimitedReader{R: source, N: initialCopySize}
	written, err := io.CopyBuffer(struct{ io.Writer }{destination}, prefix, make([]byte, initialCopySize))
	if err != nil || prefix.N != 0 {
		return written, err
	}
	rest, err := io.Copy(destination, source)
	return written + rest, err
}

// Forward copies a pair of streams in both directions while preserving half-close.
func Forward(ctx context.Context, left, right net.Conn) (ForwardResult, error) {
	var transfer struct {
		counts    ForwardResult
		closeOnce sync.Once
	}
	closeStreams := func() {
		transfer.closeOnce.Do(func() {
			left.Close()
			right.Close()
		})
	}
	stopContextClose := context.AfterFunc(ctx, closeStreams)
	defer stopContextClose()
	defer closeStreams()

	// Both directions own separate counters. Publish each error before
	// interrupting the peer so the original failure remains first.
	results := make(chan error, 2)
	copyDirection := func(destination, source net.Conn, count *int64) {
		written, err := copyStream(destination, source)
		*count = written
		if err == nil {
			if halfCloser, ok := destination.(writeHalfCloser); ok {
				err = halfCloser.CloseWrite()
			} else {
				err = errors.New("stream does not support CloseWrite")
			}
		}
		results <- err
		if err != nil {
			closeStreams()
		}
	}

	go copyDirection(right, left, &transfer.counts.LeftToRightBytes)
	copyDirection(left, right, &transfer.counts.RightToLeftBytes)
	err := errors.Join(<-results, <-results)
	return transfer.counts, err
}

// CloseReason classifies a stream error into a stable logging reason.
func CloseReason(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "link_cancelled"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "connection_reset"
	}
	if errors.Is(err, syscall.EPIPE) {
		return "broken_pipe"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return "timeout"
	}
	if errors.Is(err, net.ErrClosed) {
		return "connection_closed"
	}
	return "stream_error"
}
