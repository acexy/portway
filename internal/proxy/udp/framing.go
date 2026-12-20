// Package udp implements UDP datagram proxy runtime behavior.
package udp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/acexy/portway/internal/protocol"
)

const frameHeaderSize = 4

// DatagramWriter owns reusable framing storage for one sending goroutine.
// It must not be shared by concurrent senders.
type DatagramWriter struct {
	writer  io.Writer
	maxSize int
	buffer  []byte
}

// NewDatagramWriter creates a writer with a bounded, reusable frame buffer.
func NewDatagramWriter(writer io.Writer, maxSize int) *DatagramWriter {
	return &DatagramWriter{writer: writer, maxSize: maxSize}
}

// Write preserves one datagram boundary and coalesces the header and payload.
func (writer *DatagramWriter) Write(payload []byte) error {
	if size := frameHeaderSize + len(payload); len(payload) <= writer.maxSize && size > cap(writer.buffer) {
		writer.buffer = make([]byte, size)
	}
	return writeDatagramBuffer(writer.writer, payload, writer.maxSize, writer.buffer)
}

// ErrInvalidFrame indicates malformed UDP data framing.
var ErrInvalidFrame = errors.New("invalid UDP datagram frame")

// DatagramReader owns storage for one stream. A returned packet remains
// valid until the next Read, including when the packet has zero length.
type DatagramReader struct {
	reader  io.Reader
	maxSize int
	header  [frameHeaderSize]byte
	buffer  []byte
}

func NewDatagramReader(reader io.Reader, maxSize int) *DatagramReader {
	return &DatagramReader{reader: reader, maxSize: maxSize}
}

func (reader *DatagramReader) Read() ([]byte, error) {
	length, err := readDatagramLength(reader.reader, reader.maxSize, reader.header[:])
	if err != nil {
		return nil, err
	}
	if cap(reader.buffer) < length {
		reader.buffer = make([]byte, length, min(reader.maxSize, max(length, 2*cap(reader.buffer))))
	}
	return readPayload(reader.reader, reader.buffer[:length])
}

// ReadDatagram reads one length-prefixed UDP datagram.
func ReadDatagram(reader io.Reader, maxSize int) ([]byte, error) {
	var header [frameHeaderSize]byte
	length, err := readDatagramLength(reader, maxSize, header[:])
	if err != nil {
		return nil, err
	}
	return readPayload(reader, make([]byte, length))
}

// ReadDatagramInto reads one length-prefixed UDP datagram into caller-owned storage.
func ReadDatagramInto(reader io.Reader, buffer []byte, maxSize int) ([]byte, error) {
	var header [frameHeaderSize]byte
	length, err := readDatagramLength(reader, maxSize, header[:])
	if err != nil {
		return nil, err
	}
	if length > cap(buffer) {
		return nil, fmt.Errorf(
			"%w: payload length %d exceeds buffer capacity %d",
			ErrInvalidFrame,
			length,
			cap(buffer),
		)
	}
	return readPayload(reader, buffer[:length])
}

func readPayload(reader io.Reader, payload []byte) ([]byte, error) {
	if _, err := io.ReadFull(reader, payload); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return payload, nil
}

func readDatagramLength(reader io.Reader, maxSize int, header []byte) (int, error) {
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if maxSize < 0 || uint64(length) > uint64(maxSize) {
		return 0, fmt.Errorf(
			"%w: payload length %d exceeds %d",
			ErrInvalidFrame,
			length,
			maxSize,
		)
	}
	return int(length), nil
}

// WriteDatagram writes one length-prefixed UDP datagram.
func WriteDatagram(writer io.Writer, payload []byte, maxSize int) error {
	if len(payload) > maxSize {
		return fmt.Errorf(
			"%w: payload length %d exceeds %d",
			ErrInvalidFrame,
			len(payload),
			maxSize,
		)
	}
	var header [frameHeaderSize]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	if err := protocol.WriteFull(writer, header[:], io.ErrNoProgress); err != nil {
		return err
	}
	return protocol.WriteFull(writer, payload, io.ErrNoProgress)
}

// writeDatagramBuffer borrows storage exclusively for this synchronous write.
// Callers on hot paths keep one buffer per sending goroutine.
func writeDatagramBuffer(writer io.Writer, payload []byte, maxSize int, buffer []byte) error {
	if len(payload) > maxSize {
		return fmt.Errorf(
			"%w: payload length %d exceeds %d",
			ErrInvalidFrame,
			len(payload),
			maxSize,
		)
	}
	length := frameHeaderSize + len(payload)
	if cap(buffer) < length {
		buffer = make([]byte, length)
	}
	buffer = buffer[:length]
	binary.BigEndian.PutUint32(buffer[:frameHeaderSize], uint32(len(payload)))
	copy(buffer[frameHeaderSize:], payload)
	return protocol.WriteFull(writer, buffer, io.ErrNoProgress)
}
