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

// ReadPacket reads exactly one bounded packet record from a VNet channel.
func ReadPacket(reader io.Reader, mtu uint16) ([]byte, error) {
	header := [packetFrameHeaderSize]byte{}
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, err
	}
	if header[0] != packetFrameVersion || header[1] != 0 {
		return nil, fmt.Errorf("%w: unsupported packet frame", packetdata.ErrInvalidPacket)
	}
	length := binary.BigEndian.Uint16(header[2:])
	if length == 0 || length > mtu {
		return nil, fmt.Errorf("%w: packet length exceeds MTU", packetdata.ErrInvalidPacket)
	}
	packet := make([]byte, int(length))
	if _, err := io.ReadFull(reader, packet); err != nil {
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return packet, nil
}
