package userspace

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/acexy/portway/internal/vnet/internal/testpacket"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func TestUserspaceReturnsHostUDPRepliesToTUN(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.2"), 16, 1280, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	request := testpacket.IPv4(packetdata.ProtocolUDP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 53)
	reply := testpacket.IPv4(packetdata.ProtocolUDP, [4]byte{172, 20, 0, 3}, 53, [4]byte{172, 20, 0, 2}, 50000)
	if !runtime.ObserveHostPacket(request) {
		t.Fatal("host request was rejected")
	}
	oversized := append(bytes.Clone(reply), make([]byte, 1281-len(reply))...)
	binary.BigEndian.PutUint16(oversized[2:4], uint16(len(oversized)))
	binary.BigEndian.PutUint16(oversized[24:26], uint16(len(oversized)-20))
	if !runtime.Handle(oversized) {
		t.Fatal("oversized UDP reply reached TUN")
	}
	if runtime.Handle(reply) {
		t.Fatal("host UDP reply was captured by loopback")
	}
	if runtime.flows.Len() != 0 {
		t.Fatal("host reply created a loopback association")
	}
}

func TestHostTCPResetReleasesBothDirections(t *testing.T) {
	local, remote := [4]byte{172, 20, 0, 2}, [4]byte{172, 20, 0, 3}
	runtime := &UserspaceTCP{localIP: netip.AddrFrom4(local), mtu: 1150}
	syn := testpacket.IPv4(packetdata.ProtocolTCP, local, 50000, remote, 80)
	syn[33] = 2
	reply := testpacket.IPv4(packetdata.ProtocolTCP, remote, 80, local, 50000)
	reply[33] = packetdata.TCPResetFlag
	if !runtime.ObserveHostPacket(syn) || runtime.Handle(reply) || runtime.hostFlows.Len() != 0 {
		t.Fatal("inbound reset was swallowed or retained host ownership")
	}
	if !runtime.ObserveHostPacket(syn) {
		t.Fatal("new host connection rejected")
	}
	syn[33] = packetdata.TCPResetFlag
	if !runtime.ObserveHostPacket(syn) || runtime.hostFlows.Len() != 0 || runtime.ObserveHostPacket(syn) {
		t.Fatal("outbound reset retained or recreated host ownership")
	}
}

func TestExpiredHostFlowReleasesCapacityBeforeReadmission(t *testing.T) {
	runtime := &UserspaceTCP{localIP: netip.MustParseAddr("172.20.0.2")}
	flow := packetdata.Flow{Protocol: packetdata.ProtocolUDP, SourceIP: runtime.localIP, SourcePort: 50000,
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 53}
	for index := range userspaceTCPMaximumFlows - 1 {
		runtime.hostFlows.Set(packetdata.Key{FirstPort: uint16(index)}, time.Now().Add(time.Hour))
	}
	key := packetdata.MakeKey(flow)
	runtime.hostFlows.Set(key, time.Now().Add(-time.Second))
	if !runtime.ObserveHostFlow(flow) || runtime.hostFlows.Len() != userspaceTCPMaximumFlows {
		t.Fatal("expired host flow occupied its own capacity slot")
	}
	flow.SourcePort++
	if runtime.ObserveHostFlow(flow) {
		t.Fatal("another flow exceeded the shared capacity")
	}
}

func TestUserspaceCapacityRejectsWithoutTUNFallback(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.2"), 16, 1280, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	runtime.mutex.Lock()
	for index := range userspaceTCPMaximumFlows {
		runtime.hostFlows.Set(packetdata.Key{FirstPort: uint16(index)}, time.Now().Add(time.Hour))
	}
	runtime.mutex.Unlock()
	for _, protocol := range []uint8{packetdata.ProtocolUDP, packetdata.ProtocolTCP} {
		packet := testpacket.IPv4(protocol, [4]byte{172, 20, 0, 3}, 50000, [4]byte{172, 20, 0, 2}, 8080)
		if !runtime.Handle(packet) {
			t.Fatal("capacity rejection fell back to TUN")
		}
	}
	if runtime.flows.Len() != 0 {
		t.Fatal("capacity rejection allocated a loopback flow")
	}
}

func TestUserspaceExpiryCancelsOnlyCurrentOwner(t *testing.T) {
	for _, protocol := range []uint8{packetdata.ProtocolTCP, packetdata.ProtocolUDP} {
		runtime := &UserspaceTCP{context: t.Context(), owners: make(map[packetdata.Key]*userspaceFlowOwner)}
		key := packetdata.Key{Protocol: protocol}
		claim := func() *userspaceFlowOwner {
			runtime.flows.Set(key, time.Now().Add(time.Minute))
			owner := runtime.ownFlow(key)
			if owner == nil || runtime.ownFlow(key) != nil {
				t.Fatal("flow ownership is not exclusive")
			}
			return owner
		}
		owner := claim()
		runtime.expireFlowsAt(time.Now().Add(2 * time.Minute))
		if owner.context.Err() == nil {
			t.Fatal("expired flow did not cancel proxy")
		}
		replacement := claim()
		runtime.releaseFlow(key, owner)
		if replacement.context.Err() != nil || runtime.owners[key] != replacement {
			t.Fatal("old completion cancelled replacement")
		}
		runtime.releaseFlow(key, replacement)
		if len(runtime.owners) != 0 || runtime.Statistics() != (UserspaceStatistics{}) {
			t.Fatal("completed flow retained ownership or capacity")
		}
	}
}

func TestUserspaceOutputRefreshesFlowAndExpiredACKCannotRevive(t *testing.T) {
	runtime, err := NewUserspaceTCP(context.Background(), netip.MustParseAddr("172.20.0.3"), 16, 1150, func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 3}, 8080, [4]byte{172, 20, 0, 2}, 50000)
	packet[33] = 0x10
	flow, _ := packetdata.ParseIPv4(packet)
	key := packetdata.MakeKey(flow)
	before := time.Now()
	runtime.mutex.Lock()
	runtime.flows.Set(key, before.Add(time.Second))
	runtime.mutex.Unlock()
	runtime.observeOutput(packet)
	runtime.mutex.Lock()
	expires, _ := runtime.flows.Get(key)
	runtime.flows.Set(key, before.Add(-time.Second))
	runtime.mutex.Unlock()
	if expires.Before(before.Add(userspaceTCPFlowIdle)) {
		t.Fatal("outgoing activity did not refresh flow")
	}
	incoming := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 8080)
	incoming[33] = 0x10
	if !runtime.Handle(incoming) {
		t.Fatal("expired ACK fell back to TUN")
	}
	runtime.mutex.Lock()
	_, exists := runtime.flows.Get(key)
	runtime.mutex.Unlock()
	if exists {
		t.Fatal("expired ACK recreated flow")
	}
}

func BenchmarkUserspaceEstablishedFlow(b *testing.B) {
	runtime := &UserspaceTCP{context: b.Context(), localIP: netip.MustParseAddr("172.20.0.2")}
	expires := time.Now().Add(time.Hour)
	for i := range userspaceTCPMaximumFlows - 1 {
		key := packetdata.Key{FirstPort: uint16(i)}
		if i%2 == 0 {
			runtime.flows.Set(key, expires)
		} else {
			runtime.hostFlows.Set(key, expires)
		}
	}
	flow := packetdata.Flow{
		Protocol: packetdata.ProtocolUDP, SourceIP: runtime.localIP, SourcePort: 1234,
		DestinationIP: netip.MustParseAddr("172.20.0.3"), DestinationPort: 5678,
	}
	if !runtime.ObserveHostFlow(flow) {
		b.Fatal("could not register host flow")
	}
	runtime.waitGroup.Go(runtime.expireFlows)
	b.Cleanup(runtime.waitGroup.Wait)
	b.ReportAllocs()
	for b.Loop() {
		if !runtime.ObserveHostFlow(flow) {
			b.Fatal("established host flow was rejected")
		}
	}
}
