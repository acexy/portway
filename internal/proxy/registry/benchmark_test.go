package registry

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/acexy/portway/internal/protocol"
)

func BenchmarkProxyRegistryUpdate(b *testing.B) {
	for _, count := range []int{100, 128} {
		b.Run(fmt.Sprintf("%dHTTP", count), func(b *testing.B) {
			benchmarkProxyRegistryUpdate(b, count)
		})
	}
}

func benchmarkProxyRegistryUpdate(b *testing.B, proxyCount int) {
	manager := newTestTCPProxyManager(b)
	manager.httpEnabled = true
	manager.Attach("benchmark-client", "benchmark-session", nil)
	declarations := make([]protocol.ProxyDeclaration, proxyCount)
	for index := range declarations {
		declarations[index] = protocol.ProxyDeclaration{
			Name:          fmt.Sprintf("proxy-%03d", index),
			Type:          protocol.ProxyTypeHTTP,
			Domain:        fmt.Sprintf("proxy-%03d.example.com", index),
			PublicSchemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP},
		}
	}
	request := SyncRequest{Revision: 1, Proxies: declarations}
	result := manager.Sync("benchmark-client", "benchmark-session", request, nil)
	if result.Status != SyncStatusApplied {
		b.Fatalf("initial proxy synchronization failed: %+v", result.Error)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		request.Revision++
		result = manager.Sync("benchmark-client", "benchmark-session", request, nil)
		if result.Status != SyncStatusApplied {
			b.Fatalf("proxy synchronization failed: %+v", result.Error)
		}
	}
}

func BenchmarkProxyRegistryUpdateParallel(b *testing.B) {
	manager := newTestTCPProxyManager(b)
	manager.httpEnabled = true
	var nextWorker atomic.Uint64
	b.ReportAllocs()
	b.RunParallel(func(parallel *testing.PB) {
		id := fmt.Sprintf("client-%d", nextWorker.Add(1))
		manager.Attach(id, id, nil)
		request := SyncRequest{Proxies: []protocol.ProxyDeclaration{{
			Name: "web", Type: protocol.ProxyTypeHTTP, Domain: id + ".example.com",
			PublicSchemes: []protocol.HTTPPublicScheme{protocol.HTTPPublicSchemeHTTP},
		}}}
		for parallel.Next() {
			request.Revision++
			if result := manager.Sync(id, id, request, nil); result.Status != SyncStatusApplied {
				b.Errorf("parallel proxy synchronization failed: %+v", result.Error)
				return
			}
		}
	})
}
