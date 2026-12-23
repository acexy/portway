// Package control contains concurrency-safe control-plane helpers.
package control

import (
	"errors"
	"io"
	"os"
	"time"

	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
)

const writeTimeout = 5 * time.Second

// Writer serializes control messages written by concurrent owners.
type Writer struct {
	initialized chan struct{}
	ordinary    chan struct{}
	gate        chan struct{}
	writer      io.Writer
	logger      *logging.Logger
}

// NewWriter creates a control-plane writer.
func NewWriter(writer io.Writer) *Writer {
	return &Writer{ordinary: make(chan struct{}, 1), gate: make(chan struct{}, 1), writer: writer}
}

// NewSessionWriter enables per-frame timing only while Trace is enabled.
func NewSessionWriter(connection io.Writer, logger *logging.Logger) *Writer {
	writer := NewWriter(connection)
	writer.logger = logger
	return writer
}

// NewInitializingWriter fences asynchronous notifications until the first
// configuration response is on the wire. Only the handshake owner calls Ready.
func NewInitializingWriter(connection io.Writer, logger *logging.Logger) *Writer {
	writer := NewSessionWriter(connection, logger)
	writer.initialized = make(chan struct{})
	return writer
}

func (writer *Writer) Ready() {
	if writer.initialized != nil {
		close(writer.initialized)
	}
}

// Write sends one control message.
func (writer *Writer) Write(messageType protocol.MessageType, payload any) error {
	return writer.WriteRequest(messageType, "", payload)
}

// WriteRequest sends one request-correlated control message.
func (writer *Writer) WriteRequest(messageType protocol.MessageType, requestID string, payload any) error {
	if _, ok := writer.writer.(interface {
		io.Closer
		SetWriteDeadline(time.Time) error
	}); ok {
		return writer.writeUntil(time.Now().Add(writeTimeout), messageType, requestID, payload)
	}
	writer.gate <- struct{}{}
	defer func() { <-writer.gate }()
	return protocol.WriteControlWithRequestID(writer.writer, messageType, requestID, payload)
}

// WriteUntil bounds both serialization admission and network I/O. A timeout
// closes the stream so no writer can continue on an unhealthy control session.
func (writer *Writer) WriteUntil(deadline time.Time, messageType protocol.MessageType, payload any) error {
	if writer.initialized != nil {
		select {
		case <-writer.initialized:
		default:
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			select {
			case <-writer.initialized:
			case <-timer.C:
				_ = writer.Close()
				return os.ErrDeadlineExceeded
			}
		}
	}
	return writer.writeUntil(deadline, messageType, "", payload)
}

func (writer *Writer) writeUntil(deadline time.Time, messageType protocol.MessageType, requestID string, payload any) (err error) {
	connection, ok := writer.writer.(interface {
		io.Closer
		SetWriteDeadline(time.Time) error
	})
	if !ok {
		return errors.New("control stream does not support bounded writes")
	}
	// Serialize ordinary encoding to bound retained frames. Heartbeats may
	// overtake that queue but must still wait for any in-flight wire frame.
	var frame protocol.EncodedControl
	trace := writer.logger != nil && writer.logger.TraceEnabled()
	var wait, encoding, writing time.Duration
	if trace {
		// Registered before gate release so logging never holds a write slot.
		defer func() {
			writer.logger.TraceWithFields("control frame write finished", map[string]any{
				"event": "control_frame_write", "message_type": messageType, "frame_bytes": frame.Size(),
				"wait_us": wait.Microseconds(), "encode_us": encoding.Microseconds(),
				"write_us": writing.Microseconds(), "success": err == nil,
			})
		}()
	}
	enter := func(gate chan struct{}) bool {
		if !trace {
			return enterBefore(gate, deadline)
		}
		start := time.Now()
		ok := enterBefore(gate, deadline)
		wait += time.Since(start)
		return ok
	}
	heartbeat := messageType == protocol.MessagePing || messageType == protocol.MessagePong
	first := writer.ordinary
	if heartbeat {
		first = writer.gate
	}
	if !enter(first) {
		_ = connection.Close()
		return os.ErrDeadlineExceeded
	}
	defer func() { <-first }()
	if !time.Now().Before(deadline) {
		_ = connection.Close()
		return os.ErrDeadlineExceeded
	}
	var started time.Time
	if trace {
		started = time.Now()
	}
	frame, err = protocol.EncodeControl(messageType, requestID, payload)
	if trace {
		encoding = time.Since(started)
	}
	if err != nil {
		_ = connection.Close()
		return err
	}
	if !heartbeat {
		if !enter(writer.gate) {
			_ = connection.Close()
			return os.ErrDeadlineExceeded
		}
		defer func() { <-writer.gate }()
	}
	if !time.Now().Before(deadline) {
		_ = connection.Close()
		return os.ErrDeadlineExceeded
	}
	if err := connection.SetWriteDeadline(deadline); err != nil {
		_ = connection.Close()
		return err
	}
	if trace {
		started = time.Now()
	}
	err = frame.Write(writer.writer)
	if trace {
		writing = time.Since(started)
	}
	err = errors.Join(err, connection.SetWriteDeadline(time.Time{}))
	if err != nil {
		_ = connection.Close()
	}
	return err
}

func enterBefore(gate chan struct{}, deadline time.Time) bool {
	select {
	case gate <- struct{}{}:
		return true
	default:
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case gate <- struct{}{}:
			return true
		case <-timer.C:
			return false
		}
	}
}

// Close interrupts queued owners by closing their underlying control stream.
func (writer *Writer) Close() error {
	if closer, ok := writer.writer.(io.Closer); ok {
		return closer.Close()
	}
	return errors.New("control stream cannot be closed")
}

// WriteResponse sends one response-correlated control message.
func (writer *Writer) WriteResponse(messageType protocol.MessageType, requestID string, payload any) error {
	return writer.WriteRequest(messageType, requestID, payload)
}
