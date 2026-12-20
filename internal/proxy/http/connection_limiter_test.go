package http

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func BenchmarkConnectionLimiterSaturated(b *testing.B) {
	for _, count := range []int{1, 128, 1024} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			limiter := NewConnectionLimiter(1)
			for range count {
				limiter.register(&stdhttp.Transport{})
			}
			release, err := limiter.acquire(context.Background())
			if err != nil {
				b.Fatal(err)
			}
			defer release()
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, err := limiter.acquire(context.Background()); !errors.Is(err, errConnectionCapacity) {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestConnectionLimiterBoundsAllBindings(t *testing.T) {
	limiter := NewConnectionLimiter(1)
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := limiter.acquire(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("second acquisition error = %v, want context cancellation", err)
	}
	release()
	secondRelease, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	secondRelease()
}

func TestConnectionLimiterReclaimsIdlePoolWithoutClosingActiveRequest(t *testing.T) {
	server := httptest.NewServer(stdhttp.HandlerFunc(func(writer stdhttp.ResponseWriter, request *stdhttp.Request) {
		writer.Write([]byte("response"))
	}))
	defer server.Close()
	limiter := NewConnectionLimiter(1)
	firstConnectionClosed := make(chan struct{})
	var closeOnce sync.Once
	transport := &stdhttp.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			release, err := limiter.acquire(ctx)
			if err != nil {
				return nil, err
			}
			connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				release()
				return nil, err
			}
			return &limitedConnection{Conn: connection, release: func() {
				release()
				closeOnce.Do(func() { close(firstConnectionClosed) })
			}}, nil
		},
	}
	unregister := limiter.register(transport)
	defer unregister()
	defer transport.CloseIdleConnections()
	client := &stdhttp.Client{Transport: limiter.track(transport, "client")}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if _, err := limiter.acquire(context.Background()); !errors.Is(err, errConnectionCapacity) {
		t.Fatalf("active connection must keep its slot: %v", err)
	}
	if _, err := io.ReadAll(response.Body); err != nil {
		t.Fatalf("capacity pressure interrupted active response: %v", err)
	}
	response.Body.Close()
	for range 3 {
		response, err = client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
	}
	if limiter.idle.Len() != 1 {
		t.Fatal("idle notifications were not deduplicated")
	}
	limiter.ReclaimIdle("other", func() bool { return false })
	if limiter.idle.Len() != 1 || len(limiter.slots) != 1 {
		t.Fatal("unrelated client evicted the idle pool")
	}
	// Failed admission must not mark active-only pools for deferred closure.
	select {
	case <-firstConnectionClosed:
		t.Fatal("capacity rejection closed an active connection on return")
	default:
	}
	if len(limiter.slots) != 1 {
		t.Fatal("expected idle connection to hold global capacity")
	}
	release, err := limiter.acquire(context.Background())
	if err != nil {
		t.Fatalf("another domain could not reclaim idle capacity: %v", err)
	}
	release()
	unregister()
	if len(limiter.pools) != 0 || limiter.idle.Len() != 0 {
		t.Fatal("closed binding retained its pool registration")
	}
}

func BenchmarkReclaimIdle(b *testing.B) {
	for _, count := range []int{1, 1000, 10000} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			limiter := NewConnectionLimiter(count)
			for range count {
				pool := &stdhttp.Transport{}
				limiter.register(pool)
				limiter.markIdle(idlePool{pool: pool, clientID: "other"})
			}
			target := idlePool{pool: &stdhttp.Transport{}, clientID: "target"}
			limiter.register(target.pool)
			b.ReportAllocs()
			for b.Loop() {
				limiter.markIdle(target)
				limiter.ReclaimIdle("target", func() bool { return false })
			}
			if limiter.idle.Len() != count {
				b.Fatal("unexpected idle candidate count")
			}
		})
	}
}

func TestIdleIndexPreservesOrderAndExcludesNewReports(t *testing.T) {
	limiter := NewConnectionLimiter(3)
	first := idlePool{pool: &stdhttp.Transport{}, clientID: "first"}
	other := idlePool{pool: &stdhttp.Transport{}, clientID: "other"}
	last := idlePool{pool: &stdhttp.Transport{}, clientID: "first"}
	var unregister []func()
	for _, pool := range []idlePool{first, other, last} {
		unregister = append(unregister, limiter.register(pool.pool))
		limiter.markIdle(pool)
		limiter.markIdle(pool)
	}
	limit := limiter.idleCutoff("first")
	if limiter.takeIdle("first", limit) != first.pool {
		t.Fatal("client queue lost its first pool")
	}
	limiter.markIdle(first)
	if limiter.takeIdle("first", limit) != last.pool || limiter.takeIdle("first", limit) != nil {
		t.Fatal("reclamation crossed the original client snapshot")
	}
	if limiter.takeIdle("", limit) != other.pool || limiter.takeIdle("", limit) != nil {
		t.Fatal("global index retained a removed pool or lost a peer")
	}
	for _, remove := range unregister {
		remove()
	}
	limiter.markIdle(first)
	if len(limiter.pools) != 0 || limiter.idle.Len() != 0 || len(limiter.byClient) != 0 {
		t.Fatal("late notification revived a closed pool")
	}
}

func TestConcurrentIdleReclamationAndUnregister(t *testing.T) {
	limiter := NewConnectionLimiter(1)
	entry := idlePool{pool: &stdhttp.Transport{}, clientID: "client"}
	remove := limiter.register(entry.pool)
	var workers sync.WaitGroup
	for _, id := range []string{"", entry.clientID} {
		workers.Go(func() {
			for range 100 {
				limiter.markIdle(entry)
				limiter.ReclaimIdle(id, func() bool { return false })
			}
		})
	}
	workers.Go(remove)
	workers.Wait()
	if limiter.idle.Len() != 0 || len(limiter.byClient) != 0 {
		t.Fatal("unregistered pool left an idle entry")
	}
}
