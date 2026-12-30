package udp

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/link"
)

func BenchmarkAssociationActivity(b *testing.B) {
	current := &association{}
	b.ReportAllocs()
	for b.Loop() {
		current.touch()
	}
}

func BenchmarkAssociationLifecycle(b *testing.B) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxAssociations = 4096
	configuration.MaxNewAssociationsPerSecond = 10000
	configuration.MaxNewAssociationsPerSecondPerClient = 2000
	configuration.MaxNewAssociationsPerSecondPerProxy = 1000
	limiter := NewLimiter(configuration)
	source := netip.MustParseAddr("192.0.2.1")
	now := time.Unix(100, 0)
	b.ReportAllocs()
	for b.Loop() {
		lease, accepted := limiter.Acquire("benchmark-client", "benchmark-proxy", source, now)
		if !accepted {
			now = now.Add(time.Second)
			lease, accepted = limiter.Acquire("benchmark-client", "benchmark-proxy", source, now)
		}
		if !accepted {
			b.Fatal("association was unexpectedly rejected")
		}
		lease.Activate()
		lease.Close()
	}
}

func BenchmarkAssociationQueueParallel(b *testing.B) {
	configuration := config.DefaultUDPConfig()
	limiter := NewLimiter(configuration)
	binding := &Binding{context: context.Background(), configuration: configuration}
	b.ReportAllocs()
	b.RunParallel(func(iterations *testing.PB) {
		lease, ok := limiter.AcquireWithoutSource("client", "proxy", time.Now())
		if !ok {
			b.Error("lease rejected")
			return
		}
		defer lease.Close()
		current := newAssociation(binding, netip.AddrPort{}, link.Target{}, lease)
		defer current.cancel()
		payload := make([]byte, 1400)
		for iterations.Next() {
			if current.enqueue(payload) != enqueueAccepted {
				b.Error("queue rejected")
				return
			}
			queued := <-current.queue.Packets()
			lease.ReleaseQueue(len(queued.Payload()))
			if err := queued.Write(io.Discard, configuration.MaxDatagramSize); err != nil {
				b.Error(err)
				return
			}
		}
	})
}

func BenchmarkAssociationIdleSweep(b *testing.B) {
	for _, count := range []int{1000, 10000, 50000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			now := time.Now()
			source := netip.MustParseAddr("192.0.2.1")
			binding := &Binding{associations: make(map[netip.AddrPort]*association, count)}
			for index := range count {
				address := netip.AddrPortFrom(source, uint16(index+1))
				binding.associations[address] = &association{lastActivity: now}
			}
			cutoff := now.Add(-time.Minute)
			candidates := binding.sweepIdle(cutoff, nil)
			b.ReportAllocs()
			for b.Loop() {
				candidates = binding.sweepIdle(cutoff, candidates)
			}
		})
	}
}
