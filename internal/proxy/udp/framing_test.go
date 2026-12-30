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
			_, err := NewDatagramReader(bytes.NewReader(test.data), 64).Read()
			if !errors.Is(err, test.expected) {
				t.Fatalf("error = %v, want %v", err, test.expected)
			}
		})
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

func TestDatagramReaderValidatesBeforeGrowing(t *testing.T) {
	var stream bytes.Buffer
	reader := NewDatagramReader(&stream, 8192)
	for _, size := range []int{0, 64, 1400, 32, 8192, 0} {
		payload := bytes.Repeat([]byte("x"), size)
		if err := WriteDatagram(&stream, payload, 8192); err != nil {
			t.Fatal(err)
		}
		previous := reader.buffer
		got, err := reader.Read()
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("read size %d: %v", size, err)
		}
		if size > 0 && size <= cap(previous) && &got[0] != &previous[0] {
			t.Fatal("smaller datagram did not reuse storage")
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

// ReadDatagram reads one length-prefixed UDP datagram.
func ReadDatagram(reader io.Reader, maxSize int) ([]byte, error) {
	var header [frameHeaderSize]byte
	length, err := readDatagramLength(reader, maxSize, header[:])
	if err != nil {
		return nil, err
	}
	return readPayload(reader, make([]byte, length))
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
