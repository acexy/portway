package http

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// idleTimeoutConnection closes an upgraded connection after a full-duplex idle period.
type idleTimeoutConnection struct {
	net.Conn
	cancel   context.CancelCauseFunc
	timeout  time.Duration
	timer    *time.Timer
	mutex    sync.Mutex
	closed   bool
	deadline time.Time
}

func newIdleTimeoutConnection(connection net.Conn, timeout time.Duration, cancel context.CancelCauseFunc) *idleTimeoutConnection {
	wrapper := &idleTimeoutConnection{Conn: connection, timeout: timeout, cancel: cancel, deadline: time.Now().Add(timeout)}
	wrapper.mutex.Lock()
	wrapper.timer = time.AfterFunc(timeout, wrapper.expire)
	wrapper.mutex.Unlock()
	return wrapper
}

func (connection *idleTimeoutConnection) Read(buffer []byte) (int, error) {
	read, err := connection.Conn.Read(buffer)
	if read > 0 {
		connection.touch()
	}
	return read, err
}

func (connection *idleTimeoutConnection) Write(buffer []byte) (int, error) {
	written, err := connection.Conn.Write(buffer)
	if written > 0 {
		connection.touch()
	}
	return written, err
}

func (connection *idleTimeoutConnection) touch() {
	connection.mutex.Lock()
	defer connection.mutex.Unlock()
	if !connection.closed {
		connection.deadline = time.Now().Add(connection.timeout)
	}
}

// expire rechecks activity because an already running timer cannot be revoked.
func (connection *idleTimeoutConnection) expire() {
	connection.mutex.Lock()
	if connection.closed {
		connection.mutex.Unlock()
		return
	}
	if remaining := time.Until(connection.deadline); remaining > 0 {
		connection.timer.Reset(remaining)
		connection.mutex.Unlock()
		return
	}
	connection.closed = true
	connection.timer.Stop()
	connection.mutex.Unlock()
	connection.cancel(context.DeadlineExceeded)
	_ = connection.Conn.Close()
}

func (connection *idleTimeoutConnection) Close() error {
	connection.mutex.Lock()
	if connection.closed {
		connection.mutex.Unlock()
		return nil
	}
	connection.closed = true
	connection.timer.Stop()
	connection.mutex.Unlock()
	return connection.Conn.Close()
}

func (connection *idleTimeoutConnection) CloseWrite() error {
	closeWriter, ok := connection.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("connection does not support half-close")
	}
	return closeWriter.CloseWrite()
}

func (connection *idleTimeoutConnection) CloseRead() error {
	closeReader, ok := connection.Conn.(interface{ CloseRead() error })
	if !ok {
		return errors.New("connection does not support read half-close")
	}
	return closeReader.CloseRead()
}
