// Package netretry handles temporary socket failures in listener loops.
package netretry

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// Backoff belongs to a single listener loop. Reset it after successful I/O.
type Backoff time.Duration

func (delay *Backoff) Wait(ctx context.Context) bool {
	if *delay == 0 {
		*delay = Backoff(5 * time.Millisecond)
	} else {
		*delay = min(*delay*2, Backoff(time.Second))
	}
	timer := time.NewTimer(time.Duration(*delay))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return ctx.Err() == nil
	}
}

func Temporary(err error) bool {
	return errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM)
}

// Accept retries resource exhaustion without spinning or losing the listener.
func Accept(ctx context.Context, listener net.Listener) (net.Conn, error) {
	var delay Backoff
	for {
		conn, err := listener.Accept()
		if err == nil || !Temporary(err) || !delay.Wait(ctx) {
			return conn, err
		}
	}
}
