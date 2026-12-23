package udp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/acexy/portway/internal/protocol"
)

func TestDatagramReadDistinguishesBoundaryEOFFromTruncation(t *testing.T) {
	for _, reader := range []struct {
		name string
		read func(io.Reader) ([]byte, error)
	}{
		{"lazy", func(source io.Reader) ([]byte, error) { return NewDatagramReader(source, 64).Read() }},
		{"allocated", func(source io.Reader) ([]byte, error) { return ReadDatagram(source, 64) }},
		{"reused", func(source io.Reader) ([]byte, error) { return ReadDatagramInto(source, make([]byte, 64), 64) }},
	} {
		t.Run(reader.name, func(t *testing.T) {
			for _, test := range []struct {
				name     string
				data     []byte
				expected error
			}{
				{"boundary", nil, io.EOF},
				{"partial_header", []byte{0, 0}, io.ErrUnexpectedEOF},
				{"missing_payload", []byte{0, 0, 0, 2}, io.ErrUnexpectedEOF},
				{"partial_payload", []byte{0, 0, 0, 2, 1}, io.ErrUnexpectedEOF},
				{"empty_datagram", []byte{0, 0, 0, 0}, nil},
			} {
				t.Run(test.name, func(t *testing.T) {
					_, err := reader.read(bytes.NewReader(test.data))
					if !errors.Is(err, test.expected) {
						t.Fatalf("error = %v, want %v", err, test.expected)
					}
				})
			}
		})
	}
}

func TestDatagramFrameRoundTrip(t *testing.T) {
	for _, payload := range [][]byte{nil, []byte("portway udp")} {
		var buffer bytes.Buffer
		if err := WriteDatagram(&buffer, payload, 64); err != nil {
			t.Fatalf("write datagram: %v", err)
		}
		actual, err := ReadDatagram(&buffer, 64)
		if err != nil {
			t.Fatalf("read datagram: %v", err)
		}
		if !bytes.Equal(actual, payload) {
			t.Fatalf("unexpected payload: %q", actual)
		}
	}
}

type datagramCountingWriter struct {
	bytes.Buffer
	writes int
	limit  int
}

func (writer *datagramCountingWriter) Write(payload []byte) (int, error) {
	writer.writes++
	if writer.limit > 0 && len(payload) > writer.limit {
		payload = payload[:writer.limit]
	}
	return writer.Buffer.Write(payload)
}

func TestBufferedDatagramWritePreservesFramesAndShortWrites(t *testing.T) {
	for _, limit := range []int{0, 2} {
		writer := &datagramCountingWriter{limit: limit}
		buffer := make([]byte, frameHeaderSize+64)
		for _, payload := range [][]byte{nil, []byte("first"), []byte("second")} {
			before := writer.writes
			if err := writeDatagramBuffer(writer, payload, 64, buffer); err != nil {
				t.Fatal(err)
			}
			if limit == 0 && writer.writes-before != 1 {
				t.Fatal("frame was split across writes")
			}
		}
		for _, expected := range []string{"", "first", "second"} {
			payload, err := ReadDatagram(writer, 64)
			if err != nil || string(payload) != expected {
				t.Fatalf("payload = %q, want %q: %v", payload, expected, err)
			}
		}
		if err := writeDatagramBuffer(writer, make([]byte, 65), 64, buffer); !errors.Is(err, ErrInvalidFrame) {
			t.Fatalf("oversized frame accepted: %v", err)
		}
	}
}

type stalledDatagramWriter struct{}

func (stalledDatagramWriter) Write([]byte) (int, error) { return 0, nil }

func TestBufferedDatagramWriteRejectsNoProgress(t *testing.T) {
	if err := writeDatagramBuffer(stalledDatagramWriter{}, nil, 64, nil); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("non-progressing writer error = %v", err)
	}
}

func TestDatagramWriterCoalescesAndReusesStorage(t *testing.T) {
	output := &datagramCountingWriter{}
	writer := NewDatagramWriter(output, 64)
	for _, payload := range [][]byte{nil, []byte("one"), []byte("two")} {
		if err := writer.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	if output.writes != 3 {
		t.Fatalf("three frames used %d writes", output.writes)
	}
	for _, expected := range []string{"", "one", "two"} {
		payload, err := ReadDatagram(output, 64)
		if err != nil || string(payload) != expected {
			t.Fatalf("frame = %q, want %q: %v", payload, expected, err)
		}
	}
}

func TestDatagramFrameRejectsOversizedPayload(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteDatagram(&buffer, []byte("large"), 4); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected invalid frame error, got %v", err)
	}

	buffer.Write([]byte{0, 0, 0, 5})
	if _, err := ReadDatagram(&buffer, 4); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected invalid frame error, got %v", err)
	}
}

func TestReadDatagramIntoReusesCallerBuffer(t *testing.T) {
	payload := []byte("portway udp")
	var framed bytes.Buffer
	if err := WriteDatagram(&framed, payload, 64); err != nil {
		t.Fatal(err)
	}
	storage := make([]byte, 64)
	actual, err := ReadDatagramInto(&framed, storage, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(actual, payload) {
		t.Fatalf("unexpected payload: %q", actual)
	}
	if len(actual) > 0 && &actual[0] != &storage[0] {
		t.Fatal("datagram did not reuse caller-owned storage")
	}
}

func TestReadDatagramIntoRejectsInsufficientBuffer(t *testing.T) {
	var framed bytes.Buffer
	if err := WriteDatagram(&framed, []byte("large"), 64); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadDatagramInto(&framed, make([]byte, 4), 64); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected invalid frame error, got %v", err)
	}
}

func TestDatagramReaderValidatesBeforeGrowing(t *testing.T) {
	var stream bytes.Buffer
	reader := NewDatagramReader(&stream, 8192)
	for _, size := range []int{0, 64, 1400, 32, 8192, 0} {
		payload := bytes.Repeat([]byte("x"), size)
		if err := WriteDatagram(&stream, payload, 8192); err != nil {
			t.Fatal(err)
		}
		got, err := reader.Read()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("read size %d: %v", size, err)
		}
		if size == 64 && cap(reader.buffer) > 64 {
			t.Fatal("small packet reserved the maximum datagram")
		}
	}
	reader = NewDatagramReader(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff}), 8192)
	if _, err := reader.Read(); !errors.Is(err, ErrInvalidFrame) || cap(reader.buffer) != 0 {
		t.Fatal("invalid frame allocated storage")
	}
}

// Reference implementations for the framing tests and comparative benchmarks.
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
