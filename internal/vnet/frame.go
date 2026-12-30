package vnet

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/acexy/portway/internal/protocol"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

const (
	packetFrameVersion    = 1
	packetFrameHeaderSize = 4
)

// WritePacket writes one bounded packet record to a VNet channel.
func WritePacket(writer io.Writer, packet []byte, mtu uint16) error {
	if len(packet) == 0 || len(packet) > int(mtu) {
		return fmt.Errorf("%w: packet length exceeds MTU", packetdata.ErrInvalidPacket)
	}
	return writePacketFrame(writer, packet, make([]byte, packetFrameHeaderSize+len(packet)))
}

// The caller owns the MTU-sized frame until the synchronous write completes.
func writePacketFrame(writer io.Writer, packet, frame []byte) error {
	if len(packet) == 0 || len(packet) > len(frame)-packetFrameHeaderSize {
		return fmt.Errorf("%w: packet length exceeds MTU", packetdata.ErrInvalidPacket)
	}
	frame[0], frame[1] = packetFrameVersion, 0
	binary.BigEndian.PutUint16(frame[2:], uint16(len(packet)))
	copy(frame[packetFrameHeaderSize:], packet)
	if err := protocol.WriteFull(writer, frame[:packetFrameHeaderSize+len(packet)], io.ErrShortWrite); err != nil {
		return fmt.Errorf("write VNet packet frame: %w", err)
	}
	return nil
}

// PacketReader owns one channel's bounded frame storage. Read returns a
// borrowed packet that remains valid until the next call.
type PacketReader struct {
	reader io.Reader
	header [packetFrameHeaderSize]byte
	buffer []byte
}

func NewPacketReader(reader io.Reader, mtu uint16) *PacketReader {
	return &PacketReader{reader: reader, buffer: make([]byte, mtu)}
}

func (reader *PacketReader) Read() ([]byte, error) {
	if _, err := io.ReadFull(reader.reader, reader.header[:]); err != nil {
		return nil, err
	}
	if reader.header[0] != packetFrameVersion || reader.header[1] != 0 {
		return nil, fmt.Errorf("%w: unsupported packet frame", packetdata.ErrInvalidPacket)
	}
	length := int(binary.BigEndian.Uint16(reader.header[2:]))
	if length == 0 || length > len(reader.buffer) {
		return nil, fmt.Errorf("%w: packet length exceeds MTU", packetdata.ErrInvalidPacket)
	}
	packet := reader.buffer[:length:length]
	if _, err := io.ReadFull(reader.reader, packet); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return packet, nil
}

// ReadPacket returns an independently owned packet for a single read.
func ReadPacket(reader io.Reader, mtu uint16) ([]byte, error) {
	return NewPacketReader(reader, mtu).Read()
}
