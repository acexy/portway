package udp

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
)

func TestMirrorCopiesShareOnlyVisitorSourceQuota(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxAssociationsPerSourceIP = 1
	limiter := NewLimiter(configuration)
	visitor := mirrorVisitor{&Endpoint{}, netip.MustParseAddrPort("192.0.2.1:1234")}
	now := time.Now()
	primary, ok := limiter.acquire("primary", "udp", visitor.source.Addr(), visitor, now)
	if !ok {
		t.Fatal("primary rejected")
	}
	replica, ok := limiter.acquire("mirror", "udp", visitor.source.Addr(), visitor, now)
	if !ok || limiter.SnapshotStats().Associations != 2 {
		t.Fatal("copies must share source quota but use two associations")
	}
	primary.Close()
	if _, ok := limiter.Acquire("other", "udp", visitor.source.Addr(), now); ok {
		t.Fatal("source released before final copy")
	}
	replica.Close()
	if len(limiter.sources) != 0 || len(limiter.visitors) != 0 {
		t.Fatal("visitor quota leaked")
	}
}

func TestLimiterEnforcesAssociationAndQueueBounds(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxAssociations = 1
	configuration.MaxAssociationsPerClient = 1
	configuration.MaxAssociationsPerProxy = 1
	configuration.MaxAssociationsPerSourceIP = 1
	configuration.MaxPendingAssociations = 1
	configuration.MaxPendingAssociationsPerClient = 1
	configuration.MaxPendingAssociationsPerProxy = 1
	configuration.MaxQueuedBytesPerAssociation = 65507
	configuration.MaxQueuedBytes = 65507
	limiter := NewLimiter(configuration)
	source := netip.MustParseAddr("192.0.2.10")
	lease, allowed := limiter.Acquire("client", "proxy", source, time.Now())
	if !allowed {
		t.Fatal("first association was rejected")
	}
	if _, allowed := limiter.Acquire("client", "proxy", source, time.Now()); allowed {
		t.Fatal("association limit was not enforced")
	}
	if !lease.ReserveQueue(65507) {
		t.Fatal("valid queue reservation was rejected")
	}
	if lease.ReserveQueue(1) {
		t.Fatal("queue byte limit was not enforced")
	}
	lease.ReleaseQueue(65507)
	lease.Close()
	if _, allowed := limiter.Acquire("client", "proxy", source, time.Now()); !allowed {
		t.Fatal("released association capacity was not reusable")
	}
}

func TestRemoteLimiterPreservesRatesAndLeasesAcrossConfigurationUpdates(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxNewAssociationsPerSecond = 2
	configuration.MaxNewAssociationsPerSecondPerClient = 1
	configuration.MaxNewAssociationsPerSecondPerProxy = 1
	configuration.MaxAssociationsPerSourceIP = 1
	limiter := NewLimiter(configuration)
	now := time.Unix(100, 0)
	first, ok := limiter.AcquireWithoutSource("one", "udp", now)
	if !ok {
		t.Fatal("first association rejected")
	}
	if lease, ok := limiter.AcquireWithoutSource("one", "other", now); ok {
		lease.Close()
		t.Fatal("client rate limit was exceeded")
	}
	second, ok := limiter.AcquireWithoutSource("two", "udp", now)
	if !ok {
		t.Fatal("client rejection consumed global rate or a synthetic source limit")
	}
	configuration.MaxAssociations = 1
	limiter.UpdateConfiguration(configuration)
	if limiter.SnapshotStats().Associations != 2 {
		t.Fatal("configuration update discarded outstanding leases")
	}
	first.Activate()
	first.Close()
	second.Close()
	if lease, ok := limiter.AcquireWithoutSource("three", "udp", now); ok {
		lease.Close()
		t.Fatal("configuration update reset the current rate window")
	}
	lease, ok := limiter.AcquireWithoutSource("three", "udp", now.Add(time.Second))
	if !ok {
		t.Fatal("next rate window did not recover")
	}
	lease.Close()
	if stats := limiter.SnapshotStats(); stats.Associations != 0 || stats.PendingAssociations != 0 {
		t.Fatalf("leases retained counters: %+v", stats)
	}
}

func TestLimiterEnforcesAssociationCreationRate(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxNewAssociationsPerSecond = 1
	configuration.MaxNewAssociationsPerSecondPerClient = 1
	configuration.MaxNewAssociationsPerSecondPerProxy = 1
	limiter := NewLimiter(configuration)
	now := time.Now()
	first, allowed := limiter.Acquire(
		"client",
		"proxy",
		netip.MustParseAddr("192.0.2.10"),
		now,
	)
	if !allowed {
		t.Fatal("first association was rejected")
	}
	first.Close()
	if late, ok := limiter.AcquireWithoutSource("client", "proxy", now.Add(-time.Second)); ok {
		late.Close()
		t.Fatal("delayed acquisition reset the rate window")
	}
	if _, allowed := limiter.Acquire(
		"client",
		"proxy",
		netip.MustParseAddr("192.0.2.11"),
		now,
	); allowed {
		t.Fatal("association creation rate was not enforced")
	}
}

func TestLimiterDoesNotConsumeGlobalRateWhenClientRateRejects(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxNewAssociationsPerSecond = 2
	configuration.MaxNewAssociationsPerSecondPerClient = 1
	configuration.MaxNewAssociationsPerSecondPerProxy = 2
	limiter := NewLimiter(configuration)
	now := time.Now()

	first, allowed := limiter.Acquire(
		"client-one", "proxy", netip.MustParseAddr("192.0.2.10"), now,
	)
	if !allowed {
		t.Fatal("first association was rejected")
	}
	defer first.Close()
	if _, allowed := limiter.Acquire(
		"client-one", "proxy", netip.MustParseAddr("192.0.2.11"), now,
	); allowed {
		t.Fatal("per-client rate limit was not enforced")
	}
	second, allowed := limiter.Acquire(
		"client-two", "proxy", netip.MustParseAddr("192.0.2.12"), now,
	)
	if !allowed {
		t.Fatal("rejected client consumed the remaining global rate capacity")
	}
	second.Close()
}

func TestLimiterSoakReleasesAllAssociationAndQueueAccounting(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxNewAssociationsPerSecond = 10000
	configuration.MaxNewAssociationsPerSecondPerClient = 2000
	configuration.MaxNewAssociationsPerSecondPerProxy = 1000
	limiter := NewLimiter(configuration)
	now := time.Unix(100, 0)
	for index := range 5000 {
		lease, accepted := limiter.Acquire(
			"soak-client",
			"soak-proxy",
			netip.MustParseAddr("192.0.2.1"),
			now.Add(time.Duration(index/500)*time.Second),
		)
		if !accepted {
			t.Fatalf("association %d was unexpectedly rejected", index)
		}
		lease.Activate()
		if !lease.ReserveQueue(1024) {
			t.Fatalf("association %d could not reserve queue bytes", index)
		}
		lease.Close()
	}
	stats := limiter.SnapshotStats()
	if stats.Associations != 0 || stats.PendingAssociations != 0 || stats.QueuedBytes != 0 {
		t.Fatalf("UDP accounting leaked after soak: %+v", stats)
	}
}

func TestConcurrentQueueBudgetAndReload(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxQueuedBytes = 1024
	limiter := NewLimiter(configuration)
	leases := make([]*AssociationLease, 32)
	var workers sync.WaitGroup
	for index := range leases {
		lease, ok := limiter.AcquireWithoutSource("client", "proxy", time.Now())
		if !ok {
			t.Fatal("lease rejected")
		}
		leases[index] = lease
		workers.Go(func() { lease.ReserveQueue(128) })
	}
	workers.Wait()
	if got := limiter.SnapshotStats().QueuedBytes; got != 1024 {
		t.Fatalf("queue budget used %d bytes", got)
	}
	configuration.MaxQueuedBytes = 512
	limiter.UpdateConfiguration(configuration)
	for _, lease := range leases {
		if lease.ReserveQueue(1) {
			t.Fatal("reduced budget admitted another byte")
		}
	}
	for _, lease := range leases {
		workers.Go(lease.Activate)
		workers.Go(lease.Close)
		workers.Go(func() {
			if stats := limiter.SnapshotStats(); stats.PendingAssociations > stats.Associations {
				t.Errorf("inconsistent pending count: %+v", stats)
			}
		})
	}
	workers.Wait()
	if got := limiter.SnapshotStats(); got != (Stats{}) {
		t.Fatalf("leaked reservations: %+v", got)
	}
}
