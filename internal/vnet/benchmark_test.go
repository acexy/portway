package vnet

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/vnet/internal/flowcontrol"
	"github.com/acexy/portway/internal/vnet/internal/testpacket"
	packetdata "github.com/acexy/portway/internal/vnet/packet"
)

func BenchmarkVNetPacketFrame(b *testing.B) {
	packet := testpacket.IPv4(packetdata.ProtocolUDP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 53)
	buffer := make([]byte, packetFrameHeaderSize+len(packet))
	writer := fixedBufferWriter{buffer: buffer}
	frame := make([]byte, packetFrameHeaderSize+1280)
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	for b.Loop() {
		writer.offset = 0
		if err := writePacketFrame(&writer, packet, frame); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVNetPoolParallelFlows(b *testing.B) {
	for _, channelCount := range []int{1, 2, 4, 8} {
		b.Run(string(rune('0'+channelCount))+"Channels", func(b *testing.B) {
			pool, peers := benchmarkPool(b, channelCount)
			packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 443)
			b.ReportAllocs()
			b.SetBytes(int64(len(packet)))
			b.RunParallel(func(parallel *testing.PB) {
				index := uint8(0)
				for parallel.Next() {
					if err := pool.Send(packet, index%uint8(channelCount)); err != nil {
						b.Error(err)
						return
					}
					index++
				}
			})
			pool.Close()
			for _, peer := range peers {
				peer.Close()
			}
		})
	}
}

func BenchmarkVNetRouterDispatch(b *testing.B) {
	configuration := config.DefaultServer().VirtualNetwork
	configuration.Enabled = true
	configuration.PacketChannels = 4
	configuration.Nodes = []config.VNetNodeConfig{
		{ClientID: "source", IP: "172.20.0.2"},
		{ClientID: "target", IP: "172.20.0.3", Ports: config.VNetPortPermissions{
			UDP: config.ForwardPortPermission{PortRanges: []config.PortRange{{Start: 53, End: 53}}},
		}},
	}
	router, err := NewRouter(configuration, 65536)
	if err != nil {
		b.Fatal(err)
	}
	packet := testpacket.IPv4(packetdata.ProtocolUDP, [4]byte{172, 20, 0, 2}, 50000, [4]byte{172, 20, 0, 3}, 53)
	now := time.Now()
	b.ReportAllocs()
	b.SetBytes(int64(len(packet)))
	for b.Loop() {
		if _, err := router.RouteClientPacket("source", packet, now); err != nil {
			b.Fatal(err)
		}
	}
}

func benchmarkPool(b *testing.B, channelCount int) (*Pool, []net.Conn) {
	b.Helper()
	channels := make([]net.Conn, channelCount)
	peers := make([]net.Conn, channelCount)
	writers := make([]*PacketWriter, channelCount)
	for index := range channelCount {
		channels[index], peers[index] = net.Pipe()
		writers[index] = NewPacketWriter(context.Background(), channels[index], 1280, time.Second)
		go func(peer net.Conn) { _, _ = io.Copy(io.Discard, peer) }(peers[index])
	}
	return &Pool{
		spec:     PoolSpec{MTU: 1280, WriteTimeout: time.Second},
		channels: channels, writers: writers, done: make(chan struct{}),
	}, peers
}

type fixedBufferWriter struct {
	buffer []byte
	offset int
}

func (writer *fixedBufferWriter) Write(value []byte) (int, error) {
	written := copy(writer.buffer[writer.offset:], value)
	writer.offset += written
	return written, nil
}

// This isolates router lock contention; it is not an end-to-end throughput claim.
func BenchmarkVNetRouterParallelEstablished(b *testing.B) {
	router, err := NewRouter(testVNetConfiguration(), 65536)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	packets := make([][]byte, 64)
	for index := range packets {
		packets[index] = testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, uint16(10000+index), [4]byte{172, 20, 0, 3}, 8080)
		if _, err := router.RouteClientPacket("client-a", packets[index], now); err != nil {
			b.Fatal(err)
		}
		packets[index][33] = 0x10
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(iterations *testing.PB) {
		index := 0
		for iterations.Next() {
			if _, err := router.RouteClientPacket("client-a", packets[index%len(packets)], now); err != nil {
				b.Error(err)
				return
			}
			index++
		}
	})
}

func BenchmarkVNetFlowAdmissionChurn(b *testing.B) {
	var admission flowcontrol.Admission
	packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 10000, [4]byte{172, 20, 0, 3}, 8080)
	flow, err := packetdata.ParseIPv4(packet)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(10 * time.Millisecond)
		if err := admission.Admit(flow, now, 65536); err != nil {
			b.Fatal(err)
		}
		admission.Release(flow.SourceIP, flow.DestinationIP)
	}
}

// Measure established-flow latency while a second reader continuously requests
// admission against a full table. Setup uses the normal per-pair quota path.
func BenchmarkVNetFullRouterEstablished(b *testing.B) {
	const pairs = 64
	configuration := testVNetConfiguration()
	ports := configuration.Nodes[1].Ports
	configuration.Nodes = nil
	for i := range 2 * pairs {
		address := netip.AddrFrom4([4]byte{172, 20, 0, byte(i + 2)})
		configuration.Nodes = append(configuration.Nodes, config.VNetNodeConfig{
			ClientID: strconv.Itoa(i), IP: address.String(), Ports: ports,
		})
	}
	router, err := NewRouter(configuration, pairs*flowcontrol.MaximumPairFlows)
	if err != nil {
		b.Fatal(err)
	}
	start := time.Now().Add(-15 * time.Second)
	for index := range flowcontrol.MaximumPairFlows {
		now := start.Add(time.Duration(index) * 10 * time.Millisecond)
		for pair := range pairs {
			packet := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, byte(2 + 2*pair)}, uint16(10000+index),
				[4]byte{172, 20, 0, byte(3 + 2*pair)}, 8080)
			if _, err := router.RouteClientPacket(configuration.Nodes[2*pair].ClientID, packet, now); err != nil {
				b.Fatal(err)
			}
		}
	}
	established := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 10000, [4]byte{172, 20, 0, 3}, 8080)
	established[33] = 0x10
	candidate := testpacket.IPv4(packetdata.ProtocolTCP, [4]byte{172, 20, 0, 2}, 55000, [4]byte{172, 20, 0, 3}, 8080)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := router.RouteClientPacket("0", candidate, time.Now()); err != ErrFlowCapacity {
				b.Errorf("full table admission: %v", err)
				return
			}
		}
	}()
	defer func() { close(stop); <-done }()
	// Histogram buckets are 10 ns wide; the final bucket includes all samples above 100 us.
	var latency [10001]int
	for b.Loop() {
		now := time.Now()
		if _, err := router.RouteClientPacket("0", established, now); err != nil {
			b.Fatal(err)
		}
		bucket := min(int(time.Since(now).Nanoseconds()/10), len(latency)-1)
		latency[bucket]++
	}
	count := 0
	for bucket, n := range latency {
		count += n
		if count >= b.N-b.N/100 {
			b.ReportMetric(float64(bucket*10), "ns/p99")
			break
		}
	}
}
