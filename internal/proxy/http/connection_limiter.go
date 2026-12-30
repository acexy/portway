package http

import (
	"container/ring"
	"context"
	"errors"
	"net"
	stdhttp "net/http"
	"net/http/httptrace"
	"sync"
)

var errConnectionCapacity = errors.New("HTTP backend connection capacity reached")

const responseBufferSize = 32 * 1024
const maxIdleResponseBuffers = 32

// Each response borrows one private buffer until ReverseProxy finishes copying.
type responseBufferPool chan []byte

func (pool responseBufferPool) Get() []byte {
	select {
	case buffer := <-pool:
		return buffer
	default:
		return make([]byte, responseBufferSize)
	}
}

func (pool responseBufferPool) Put(buffer []byte) {
	// Idle buffers can outlive their binding and be reused by another domain.
	clear(buffer)
	select {
	case pool <- buffer:
	default:
	}
}

// ConnectionLimiter bounds pooled backend connections across all domains.
type ConnectionLimiter struct {
	slots           chan struct{}
	mutex           sync.Mutex
	pools           map[*stdhttp.Transport]*idleCandidate
	idle            *ring.Ring
	byClient        map[string]*ring.Ring
	sequence        uint64
	responseBuffers responseBufferPool
}

// NewConnectionLimiter creates one context-aware global connection limiter.
func NewConnectionLimiter(maximum int) *ConnectionLimiter {
	if maximum < 1 {
		maximum = 1
	}
	return &ConnectionLimiter{
		slots:           make(chan struct{}, maximum),
		pools:           make(map[*stdhttp.Transport]*idleCandidate),
		byClient:        make(map[string]*ring.Ring),
		responseBuffers: make(responseBufferPool, min(maximum, maxIdleResponseBuffers)),
	}
}

func (limiter *ConnectionLimiter) acquire(ctx context.Context) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if release := limiter.tryAcquire(); release != nil {
		return release, nil
	}
	// Transport owns the idle/active transition. Asking it to evict avoids
	// closing a connection that a request has concurrently taken from the pool.
	// Only pools that have reported idle connections become candidates.
	limit := limiter.idleCutoff("")
	for limit != 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pool := limiter.takeIdle("", limit)
		if pool == nil {
			break
		}
		pool.CloseIdleConnections()
		if release := limiter.tryAcquire(); release != nil {
			return release, nil
		}
	}
	if release := limiter.tryAcquire(); release != nil {
		return release, nil
	}
	return nil, errConnectionCapacity
}

func (limiter *ConnectionLimiter) register(pool *stdhttp.Transport) func() {
	limiter.mutex.Lock()
	limiter.pools[pool] = &idleCandidate{}
	limiter.mutex.Unlock()
	return func() {
		limiter.mutex.Lock()
		if candidate := limiter.pools[pool]; candidate != nil && candidate.sequence != 0 {
			limiter.removeIdleLocked(candidate)
		}
		delete(limiter.pools, pool)
		limiter.mutex.Unlock()
	}
}

type idlePool struct {
	pool     *stdhttp.Transport
	clientID string
}

// A registered pool can have at most one entry in each FIFO.
type idleCandidate struct {
	idlePool
	global   ring.Ring
	client   ring.Ring
	sequence uint64
}

// Embed both nodes in the registration so repeated eviction and return do
// not allocate a list element per notification. Each head is the oldest pool.
func appendIdle(head, node *ring.Ring) *ring.Ring {
	if head == nil {
		return node
	}
	head.Prev().Link(node)
	return head
}

func unlinkIdle(head, node *ring.Ring) *ring.Ring {
	next := node.Next()
	if next == node {
		return nil
	}
	node.Prev().Unlink(1)
	if head == node {
		return next
	}
	return head
}

func (limiter *ConnectionLimiter) queueLocked(clientID string) *ring.Ring {
	if clientID == "" {
		return limiter.idle
	}
	return limiter.byClient[clientID]
}

// A pool reported idle again after this snapshot belongs to a later pass.
func (limiter *ConnectionLimiter) idleCutoff(clientID string) uint64 {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	if limiter.queueLocked(clientID) != nil {
		return limiter.sequence
	}
	return 0
}

func (limiter *ConnectionLimiter) takeIdle(clientID string, limit uint64) *stdhttp.Transport {
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	queue := limiter.queueLocked(clientID)
	if queue == nil {
		return nil
	}
	candidate := queue.Value.(*idleCandidate)
	if candidate.sequence > limit {
		return nil
	}
	limiter.removeIdleLocked(candidate)
	return candidate.pool
}

func (limiter *ConnectionLimiter) removeIdleLocked(candidate *idleCandidate) {
	limiter.idle = unlinkIdle(limiter.idle, &candidate.global)
	queue := unlinkIdle(limiter.byClient[candidate.clientID], &candidate.client)
	if queue == nil {
		delete(limiter.byClient, candidate.clientID)
	} else {
		limiter.byClient[candidate.clientID] = queue
	}
	candidate.sequence = 0
}

// ReclaimIdle checks capacity and closes transports outside the index lock.
func (limiter *ConnectionLimiter) ReclaimIdle(clientID string, available func() bool) {
	limit := limiter.idleCutoff(clientID)
	for limit != 0 && !available() {
		pool := limiter.takeIdle(clientID, limit)
		if pool == nil {
			return
		}
		pool.CloseIdleConnections()
	}
}

func (limiter *ConnectionLimiter) track(pool *stdhttp.Transport, clientID string) stdhttp.RoundTripper {
	return idleTrackingTransport{idlePool: idlePool{pool: pool, clientID: clientID}, limiter: limiter}
}

type idleTrackingTransport struct {
	idlePool
	limiter *ConnectionLimiter
}

func (limiter *ConnectionLimiter) markIdle(pool idlePool) {
	limiter.mutex.Lock()
	if candidate := limiter.pools[pool.pool]; candidate != nil && candidate.sequence == 0 {
		limiter.sequence++
		candidate.sequence = limiter.sequence
		candidate.idlePool = pool
		candidate.global.Value, candidate.client.Value = candidate, candidate
		limiter.idle = appendIdle(limiter.idle, &candidate.global)
		limiter.byClient[pool.clientID] = appendIdle(limiter.byClient[pool.clientID], &candidate.client)
	}
	limiter.mutex.Unlock()
}

func (transport idleTrackingTransport) RoundTrip(request *stdhttp.Request) (*stdhttp.Response, error) {
	trace := &httptrace.ClientTrace{PutIdleConn: func(err error) {
		if err != nil {
			return
		}
		transport.limiter.markIdle(transport.idlePool)
	}}
	return transport.pool.RoundTrip(request.WithContext(httptrace.WithClientTrace(request.Context(), trace)))
}

func (limiter *ConnectionLimiter) tryAcquire() func() {
	select {
	case limiter.slots <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-limiter.slots })
		}
	default:
		return nil
	}
}

type limitedConnection struct {
	net.Conn
	release func()
}

func (connection *limitedConnection) Close() error {
	err := connection.Conn.Close()
	connection.release()
	return err
}

func (connection *limitedConnection) CloseWrite() error {
	closeWriter, ok := connection.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("connection does not support half-close")
	}
	return closeWriter.CloseWrite()
}

func (connection *limitedConnection) CloseRead() error {
	closeReader, ok := connection.Conn.(interface{ CloseRead() error })
	if !ok {
		return errors.New("connection does not support read half-close")
	}
	return closeReader.CloseRead()
}
