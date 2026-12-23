package udp

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/acexy/portway/internal/config"
)

type rateCounter struct {
	window time.Time
	count  int
}

// A visitor consumes one source slot across the copies on one public socket.
type mirrorVisitor struct {
	endpoint *Endpoint
	source   netip.AddrPort
}

// Limiter owns global UDP association, rate, and queued-byte accounting.
type Limiter struct {
	configuration     config.UDPConfig
	mutex             sync.RWMutex
	total             int
	pending           int
	queuedBytes       atomic.Int64
	clients           map[string]int
	pendingClients    map[string]int
	proxies           map[string]int
	pendingProxies    map[string]int
	sources           map[netip.Addr]int
	visitors          map[mirrorVisitor]int
	globalRate        rateCounter
	clientRates       map[string]rateCounter
	proxyRates        map[string]rateCounter
	rateCleanupWindow time.Time
}

// Stats is a low-cardinality snapshot of UDP resource accounting.
type Stats struct {
	Associations        int
	PendingAssociations int
	QueuedBytes         int
}

// SnapshotStats returns aggregate UDP accounting values.
func (limiter *Limiter) SnapshotStats() Stats {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	return Stats{
		Associations:        limiter.total,
		PendingAssociations: limiter.pending,
		QueuedBytes:         int(limiter.queuedBytes.Load()),
	}
}

// NewLimiter creates a process-scoped UDP limiter.
func NewLimiter(configuration config.UDPConfig) *Limiter {
	return &Limiter{
		configuration:  configuration,
		clients:        make(map[string]int),
		pendingClients: make(map[string]int),
		proxies:        make(map[string]int),
		pendingProxies: make(map[string]int),
		sources:        make(map[netip.Addr]int),
		visitors:       make(map[mirrorVisitor]int),
		clientRates:    make(map[string]rateCounter),
		proxyRates:     make(map[string]rateCounter),
	}
}

// UpdateConfiguration preserves live leases and rate windows across reloads.
// The caller must validate the configuration before publishing it.
func (limiter *Limiter) UpdateConfiguration(configuration config.UDPConfig) {
	limiter.mutex.Lock()
	limiter.configuration = configuration
	limiter.mutex.Unlock()
}

// AssociationLease owns all accounting for one UDP association.
type AssociationLease struct {
	limiter  *Limiter
	clientID string
	proxyKey string
	source   netip.Addr
	visitor  mirrorVisitor
	mutex    sync.Mutex
	pending  bool
	queued   int
	closed   bool
}

// Acquire reserves capacity for a pending association.
func (limiter *Limiter) Acquire(
	clientID string,
	proxyName string,
	source netip.Addr,
	now time.Time,
) (*AssociationLease, bool) {
	return limiter.acquire(clientID, proxyName, source, mirrorVisitor{}, now)
}

// AcquireWithoutSource enforces aggregate limits where the remote visitor IP is
// unavailable. It deliberately does not invent a shared source-IP identity.
func (limiter *Limiter) AcquireWithoutSource(clientID, name string, now time.Time) (*AssociationLease, bool) {
	return limiter.acquire(clientID, name, netip.Addr{}, mirrorVisitor{}, now)
}

func (limiter *Limiter) acquire(clientID, proxyName string, source netip.Addr, visitor mirrorVisitor, now time.Time) (*AssociationLease, bool) {
	source = source.Unmap()
	proxyKey := clientID + "\x00" + proxyName
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	limiter.cleanupRates(now)
	chargeSource := source.IsValid() && (visitor.endpoint == nil || limiter.visitors[visitor] == 0)
	if limiter.total >= limiter.configuration.MaxAssociations ||
		limiter.clients[clientID] >= limiter.configuration.MaxAssociationsPerClient ||
		limiter.proxies[proxyKey] >= limiter.configuration.MaxAssociationsPerProxy ||
		(chargeSource && limiter.sources[source] >= limiter.configuration.MaxAssociationsPerSourceIP) ||
		limiter.pending >= limiter.configuration.MaxPendingAssociations ||
		limiter.pendingClients[clientID] >= limiter.configuration.MaxPendingAssociationsPerClient ||
		limiter.pendingProxies[proxyKey] >= limiter.configuration.MaxPendingAssociationsPerProxy ||
		!rateAllowed(limiter.globalRate, now, limiter.configuration.MaxNewAssociationsPerSecond) ||
		!mapRateAllowed(limiter.clientRates, clientID, now, limiter.configuration.MaxNewAssociationsPerSecondPerClient) ||
		!mapRateAllowed(limiter.proxyRates, proxyKey, now, limiter.configuration.MaxNewAssociationsPerSecondPerProxy) {
		return nil, false
	}
	limiter.globalRate = incrementRate(limiter.globalRate, now)
	limiter.clientRates[clientID] = incrementRate(limiter.clientRates[clientID], now)
	limiter.proxyRates[proxyKey] = incrementRate(limiter.proxyRates[proxyKey], now)
	limiter.total++
	limiter.pending++
	limiter.clients[clientID]++
	limiter.pendingClients[clientID]++
	limiter.proxies[proxyKey]++
	limiter.pendingProxies[proxyKey]++
	if visitor.endpoint != nil {
		limiter.visitors[visitor]++
	}
	if chargeSource {
		limiter.sources[source]++
	}
	return &AssociationLease{
		limiter:  limiter,
		clientID: clientID,
		proxyKey: proxyKey,
		source:   source,
		visitor:  visitor,
		pending:  true,
	}, true
}

func (limiter *Limiter) cleanupRates(now time.Time) {
	window := now.Truncate(time.Second)
	if limiter.rateCleanupWindow.Equal(window) {
		return
	}
	limiter.rateCleanupWindow = window
	for key, counter := range limiter.clientRates {
		if !counter.window.Equal(window) {
			delete(limiter.clientRates, key)
		}
	}
	for key, counter := range limiter.proxyRates {
		if !counter.window.Equal(window) {
			delete(limiter.proxyRates, key)
		}
	}
}

func rateAllowed(counter rateCounter, now time.Time, limit int) bool {
	window := now.Truncate(time.Second)
	if !counter.window.Equal(window) {
		return limit > 0
	}
	return counter.count < limit
}

func mapRateAllowed(
	counters map[string]rateCounter,
	key string,
	now time.Time,
	limit int,
) bool {
	return rateAllowed(counters[key], now, limit)
}

func incrementRate(counter rateCounter, now time.Time) rateCounter {
	window := now.Truncate(time.Second)
	if !counter.window.Equal(window) {
		return rateCounter{window: window, count: 1}
	}
	counter.count++
	return counter
}

// Activate transitions a pending association to active accounting.
func (lease *AssociationLease) Activate() {
	lease.mutex.Lock()
	if lease.closed || !lease.pending {
		lease.mutex.Unlock()
		return
	}
	lease.pending = false
	lease.mutex.Unlock()

	lease.limiter.mutex.Lock()
	lease.limiter.pending--
	decrement(lease.limiter.pendingClients, lease.clientID)
	decrement(lease.limiter.pendingProxies, lease.proxyKey)
	lease.limiter.mutex.Unlock()
}

// ReserveQueue reserves queued payload bytes for this association.
func (lease *AssociationLease) ReserveQueue(size int) bool {
	lease.mutex.Lock()
	defer lease.mutex.Unlock()
	// A read lock fences configuration publication, not other associations.
	limiter := lease.limiter
	limiter.mutex.RLock()
	defer limiter.mutex.RUnlock()
	if lease.closed || size < 0 || size > limiter.configuration.MaxQueuedBytesPerAssociation-lease.queued {
		return false
	}
	for {
		used := limiter.queuedBytes.Load()
		if int64(size) > int64(limiter.configuration.MaxQueuedBytes)-used {
			return false
		}
		if limiter.queuedBytes.CompareAndSwap(used, used+int64(size)) {
			lease.queued += size
			return true
		}
	}
}

// ReleaseQueue releases queued payload bytes.
func (lease *AssociationLease) ReleaseQueue(size int) {
	lease.mutex.Lock()
	if lease.closed {
		lease.mutex.Unlock()
		return
	}
	lease.queued -= size
	lease.limiter.queuedBytes.Add(-int64(size))
	lease.mutex.Unlock()
}

// Close releases all association accounting exactly once.
func (lease *AssociationLease) Close() {
	lease.mutex.Lock()
	if lease.closed {
		lease.mutex.Unlock()
		return
	}
	lease.closed = true
	pending := lease.pending
	queued := lease.queued
	lease.queued = 0
	lease.mutex.Unlock()

	lease.limiter.mutex.Lock()
	lease.limiter.total--
	decrement(lease.limiter.clients, lease.clientID)
	decrement(lease.limiter.proxies, lease.proxyKey)
	if lease.visitor.endpoint != nil {
		decrement(lease.limiter.visitors, lease.visitor)
	}
	if lease.source.IsValid() && lease.limiter.visitors[lease.visitor] == 0 {
		decrement(lease.limiter.sources, lease.source)
	}
	if pending {
		lease.limiter.pending--
		decrement(lease.limiter.pendingClients, lease.clientID)
		decrement(lease.limiter.pendingProxies, lease.proxyKey)
	}
	lease.limiter.queuedBytes.Add(-int64(queued))
	lease.limiter.mutex.Unlock()
}

func decrement[K comparable](values map[K]int, key K) {
	if values[key] <= 1 {
		delete(values, key)
		return
	}
	values[key]--
}
