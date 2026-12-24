// Package packet validates IPv4 packets and identifies managed virtual network flows.
package packet

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	ipv4MinimumHeaderLength = 20
	ProtocolTCP             = 6
	ProtocolUDP             = 17
	tcpFINFlag              = 0x01
	tcpSYNFlag              = 0x02
	// TCPResetFlag identifies a reset in packet headers and peer flow notices.
	TCPResetFlag = 0x04
	tcpACKFlag   = 0x10
)

// ErrInvalidPacket identifies malformed or unsupported VNet input.
var ErrInvalidPacket = errors.New("invalid VNet packet")

// Flow contains the directional TCP or UDP endpoints and flags of one packet.
type Flow struct {
	Protocol        uint8
	SourceIP        netip.Addr
	SourcePort      uint16
	DestinationIP   netip.Addr
	DestinationPort uint16
	TCPFlags        uint8
}

// IsTCPStart reports whether the packet starts a new TCP flow.
func (flow Flow) IsTCPStart() bool {
	return flow.Protocol == ProtocolTCP && flow.TCPFlags&(tcpFINFlag|tcpSYNFlag|TCPResetFlag|tcpACKFlag) == tcpSYNFlag
}

// IsTCPReset reports whether the packet terminates a TCP flow immediately.
func (flow Flow) IsTCPReset() bool {
	return flow.Protocol == ProtocolTCP && flow.TCPFlags&TCPResetFlag != 0
}

// ParseIPv4 validates one complete, unfragmented TCP or UDP IPv4 packet.
func ParseIPv4(packet []byte) (Flow, error) {
	if len(packet) < ipv4MinimumHeaderLength || packet[0]>>4 != 4 {
		return Flow{}, fmt.Errorf("%w: invalid IPv4 header", ErrInvalidPacket)
	}
	headerLength := int(packet[0]&0x0f) * 4
	if headerLength < ipv4MinimumHeaderLength || headerLength > len(packet) {
		return Flow{}, fmt.Errorf("%w: invalid IPv4 header length", ErrInvalidPacket)
	}
	totalLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if totalLength != len(packet) {
		return Flow{}, fmt.Errorf("%w: IPv4 total length mismatch", ErrInvalidPacket)
	}
	fragment := binary.BigEndian.Uint16(packet[6:8])
	if fragment&0x3fff != 0 {
		return Flow{}, fmt.Errorf("%w: IPv4 fragmentation is unsupported", ErrInvalidPacket)
	}
	protocol := packet[9]
	if protocol != ProtocolTCP && protocol != ProtocolUDP {
		return Flow{}, fmt.Errorf("%w: unsupported IPv4 protocol", ErrInvalidPacket)
	}
	minimumTransportLength := 8
	if protocol == ProtocolTCP {
		minimumTransportLength = 20
	}
	if totalLength < headerLength+minimumTransportLength {
		return Flow{}, fmt.Errorf("%w: truncated transport header", ErrInvalidPacket)
	}
	flow := Flow{
		Protocol:        protocol,
		SourceIP:        netip.AddrFrom4([4]byte(packet[12:16])),
		SourcePort:      binary.BigEndian.Uint16(packet[headerLength : headerLength+2]),
		DestinationIP:   netip.AddrFrom4([4]byte(packet[16:20])),
		DestinationPort: binary.BigEndian.Uint16(packet[headerLength+2 : headerLength+4]),
	}
	if flow.SourcePort == 0 || flow.DestinationPort == 0 {
		return Flow{}, fmt.Errorf("%w: zero transport port", ErrInvalidPacket)
	}
	if protocol == ProtocolTCP {
		tcpHeaderLength := int(packet[headerLength+12]>>4) * 4
		if tcpHeaderLength < 20 || headerLength+tcpHeaderLength > totalLength {
			return Flow{}, fmt.Errorf("%w: invalid TCP header length", ErrInvalidPacket)
		}
		flow.TCPFlags = packet[headerLength+13]
		if flow.TCPFlags&tcpSYNFlag != 0 && flow.TCPFlags&(tcpFINFlag|TCPResetFlag) != 0 {
			return Flow{}, fmt.Errorf("%w: conflicting TCP flags", ErrInvalidPacket)
		}
	} else {
		udpLength := int(binary.BigEndian.Uint16(packet[headerLength+4 : headerLength+6]))
		if udpLength < 8 || headerLength+udpLength != totalLength {
			return Flow{}, fmt.Errorf("%w: invalid UDP length", ErrInvalidPacket)
		}
	}
	return flow, nil
}

// ChannelIndex maps both directions of one flow to the same channel index.
func ChannelIndex(flow Flow, channelCount uint8) (uint8, error) {
	if channelCount == 0 || channelCount > 8 {
		return 0, errors.New("VNet channel count must be between 1 and 8")
	}
	if !flow.SourceIP.Is4() || !flow.DestinationIP.Is4() ||
		(flow.Protocol != ProtocolTCP && flow.Protocol != ProtocolUDP) {
		return 0, errors.New("VNet flow must contain IPv4 TCP or UDP endpoints")
	}
	if channelCount == 1 {
		return 0, nil
	}
	key := MakeKey(flow)
	encoded := [13]byte{key.Protocol}
	copy(encoded[1:5], key.FirstIP[:])
	binary.BigEndian.PutUint16(encoded[5:7], key.FirstPort)
	copy(encoded[7:11], key.SecondIP[:])
	binary.BigEndian.PutUint16(encoded[11:13], key.SecondPort)
	digest := sha256.Sum256(encoded[:])
	return uint8(binary.BigEndian.Uint64(digest[:8]) % uint64(channelCount)), nil
}

func endpointLess(leftIP netip.Addr, leftPort uint16, rightIP netip.Addr, rightPort uint16) bool {
	comparison := leftIP.Compare(rightIP)
	return comparison < 0 || comparison == 0 && leftPort < rightPort
}
