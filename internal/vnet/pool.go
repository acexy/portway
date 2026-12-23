package vnet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/acexy/golang-toolkit/util/coll"
	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/protocol"
)

const vnetChannelTicketBytes = 32

// PoolSpec binds a complete channel pool to one authenticated transport generation.
type PoolSpec struct {
	ClientID            string
	SessionID           string
	TransportGeneration uint64
	VirtualIP           string
	PoolGeneration      uint64
	ChannelCount        uint8
	MTU                 uint16
	WriteTimeout        time.Duration
	Authentication      authentication.Context
}

type pendingChannel struct {
	ticketDigest [sha256.Size]byte
	connection   net.Conn
	ready        bool
}

type pendingPool struct {
	queueCounters *packetQueueCounters
	spec          PoolSpec
	channels      []pendingChannel
	expiresAt     time.Time
	timer         *time.Timer
	done          chan struct{}
	closeOnce     sync.Once
}

// Pool is one atomically activated set of VNet packet channels.
type Pool struct {
	queueCounters *packetQueueCounters
	spec          PoolSpec
	channels      []net.Conn
	writers       []*PacketWriter
	done          chan struct{}
	closeOnce     sync.Once
	queueMutex    sync.Mutex
	queues        []chan queuedPacket
	writersDone   sync.WaitGroup
}

// PoolBroker owns pending and active VNet channel pool generations.
type PoolBroker struct {
	queueCounters packetQueueCounters
	mutex         sync.Mutex
	pending       map[string]*pendingPool
	active        map[string]*Pool
	closed        bool
}

// NewPoolBroker creates an empty VNet pool broker.
func NewPoolBroker() *PoolBroker {
	return &PoolBroker{
		pending: make(map[string]*pendingPool),
		active:  make(map[string]*Pool),
	}
}

// Prepare creates one ticket per channel index and replaces older pending state.
func (broker *PoolBroker) Prepare(spec PoolSpec, lifetime time.Duration) ([]protocol.OpenVNetChannel, error) {
	if spec.ClientID == "" || spec.SessionID == "" || spec.VirtualIP == "" ||
		spec.PoolGeneration == 0 || spec.ChannelCount < 1 || spec.ChannelCount > 8 || spec.MTU < 68 ||
		spec.WriteTimeout <= 0 {
		return nil, errors.New("invalid VNet pool specification")
	}
	if lifetime <= 0 {
		return nil, errors.New("VNet pool ticket lifetime must be positive")
	}
	expiresAt := time.Now().Add(lifetime)
	pending := &pendingPool{
		queueCounters: &broker.queueCounters,
		spec:          spec,
		channels:      make([]pendingChannel, int(spec.ChannelCount)),
		expiresAt:     expiresAt,
		done:          make(chan struct{}),
	}
	offers := make([]protocol.OpenVNetChannel, int(spec.ChannelCount))
	for index := range pending.channels {
		ticket := make([]byte, vnetChannelTicketBytes)
		if _, err := rand.Read(ticket); err != nil {
			closePendingPool(pending)
			return nil, fmt.Errorf("generate VNet channel ticket: %w", err)
		}
		pending.channels[index].ticketDigest = sha256.Sum256(ticket)
		offers[index] = protocol.OpenVNetChannel{
			PoolGeneration:  spec.PoolGeneration,
			ChannelIndex:    uint8(index),
			ChannelCount:    spec.ChannelCount,
			Ticket:          base64.RawURLEncoding.EncodeToString(ticket),
			ExpiresAtUnixMS: expiresAt.UnixMilli(),
		}
	}
	broker.mutex.Lock()
	if broker.closed {
		broker.mutex.Unlock()
		closePendingPool(pending)
		return nil, errors.New("VNet pool broker is closed")
	}
	previous := broker.pending[spec.ClientID]
	broker.pending[spec.ClientID] = pending
	pending.timer = time.AfterFunc(lifetime, func() { broker.expire(spec.ClientID, spec.PoolGeneration) })
	broker.mutex.Unlock()
	closePendingPool(previous)
	return offers, nil
}

// Bind validates one channel and blocks while the broker owns its connection.
func (broker *PoolBroker) Bind(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindVNetChannel,
	authenticationContext authentication.Context,
	onBound func() error,
	onActive func(*Pool),
) error {
	return broker.BindGuarded(ctx, connection, binding, authenticationContext, nil, onBound, onActive)
}

// BindGuarded validates both the provisional claim and the final publication.
// A revocation may have completed while the acknowledgement was in flight.
func (broker *PoolBroker) BindGuarded(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindVNetChannel,
	authenticationContext authentication.Context,
	guard authentication.BindingGuard,
	onBound func() error,
	onActive func(*Pool),
) error {
	ticket, err := base64.RawURLEncoding.DecodeString(binding.Ticket)
	if err != nil || len(ticket) != vnetChannelTicketBytes {
		return errors.New("invalid VNet channel ticket")
	}
	digest := sha256.Sum256(ticket)
	release, err := guard.Enter()
	if err != nil {
		return err
	}
	broker.mutex.Lock()
	if broker.closed {
		broker.mutex.Unlock()
		release()
		return errors.New("VNet pool broker is closed")
	}
	pending := broker.pending[binding.ClientID]
	if pending == nil || !time.Now().Before(pending.expiresAt) ||
		!bindingMatchesPool(binding, pending.spec, authenticationContext) ||
		int(binding.ChannelIndex) >= len(pending.channels) {
		broker.mutex.Unlock()
		release()
		return errors.New("invalid VNet channel binding")
	}
	channel := &pending.channels[binding.ChannelIndex]
	if channel.connection != nil || subtle.ConstantTimeCompare(digest[:], channel.ticketDigest[:]) != 1 {
		broker.mutex.Unlock()
		release()
		return errors.New("invalid VNet channel binding")
	}
	channel.connection = connection
	broker.mutex.Unlock()
	release()
	// Claim the ticket before I/O, but never expose an unacknowledged channel.
	stopCancellation := context.AfterFunc(ctx, func() {
		broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
	})
	defer stopCancellation()
	if onBound != nil {
		if err := onBound(); err != nil {
			broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
			return err
		}
	}
	release, err = guard.Enter()
	if err != nil {
		broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
		return err
	}
	broker.mutex.Lock()
	if broker.pending[binding.ClientID] != pending || ctx.Err() != nil || !time.Now().Before(pending.expiresAt) {
		broker.mutex.Unlock()
		release()
		broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
		return net.ErrClosed
	}
	channel.ready = true
	complete := true
	for index := range pending.channels {
		complete = complete && pending.channels[index].ready
	}
	var pool *Pool
	var previous *Pool
	if complete {
		delete(broker.pending, binding.ClientID)
		pending.timer.Stop()
		pool = activatePendingPool(pending)
		previous = broker.active[binding.ClientID]
		broker.active[binding.ClientID] = pool
	}
	done := pending.done
	broker.mutex.Unlock()
	release()
	if previous != nil {
		previous.Close()
	}
	if pool != nil && onActive != nil {
		onActive(pool)
	}
	select {
	case <-ctx.Done():
		broker.RemoveGeneration(binding.ClientID, binding.SessionID, binding.PoolGeneration)
		return ctx.Err()
	case <-done:
		if pool != nil {
			pool.writersDone.Wait()
		}
		return nil
	}
}

// Close releases every pending and active pool.
func (broker *PoolBroker) Close() {
	broker.mutex.Lock()
	if broker.closed {
		broker.mutex.Unlock()
		return
	}
	broker.closed = true
	pending := coll.MapValues(broker.pending)
	active := coll.MapValues(broker.active)
	broker.pending = make(map[string]*pendingPool)
	broker.active = make(map[string]*Pool)
	broker.mutex.Unlock()
	for _, pool := range pending {
		closePendingPool(pool)
	}
	for _, pool := range active {
		pool.Close()
	}
}

// Active returns the current pool for one client.
func (broker *PoolBroker) Active(clientID string) (*Pool, bool) {
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	pool, exists := broker.active[clientID]
	return pool, exists
}

// Remove closes pending and active resources owned by one exact session.
func (broker *PoolBroker) Remove(clientID string, sessionID string) {
	broker.RemoveGeneration(clientID, sessionID, 0)
}

// RemoveGeneration removes only the exact generation; zero means the entire session.
func (broker *PoolBroker) RemoveGeneration(clientID string, sessionID string, generation uint64) {
	broker.mutex.Lock()
	pending := broker.pending[clientID]
	if pending != nil && pending.spec.SessionID == sessionID &&
		(generation == 0 || pending.spec.PoolGeneration == generation) {
		delete(broker.pending, clientID)
	} else {
		pending = nil
	}
	pool := broker.active[clientID]
	if pool != nil && pool.spec.SessionID == sessionID &&
		(generation == 0 || pool.spec.PoolGeneration == generation) {
		delete(broker.active, clientID)
	} else {
		pool = nil
	}
	broker.mutex.Unlock()
	closePendingPool(pending)
	if pool != nil {
		pool.Close()
	}
}

func (broker *PoolBroker) expire(clientID string, generation uint64) {
	broker.mutex.Lock()
	pending := broker.pending[clientID]
	if pending != nil && pending.spec.PoolGeneration == generation {
		delete(broker.pending, clientID)
	} else {
		pending = nil
	}
	broker.mutex.Unlock()
	closePendingPool(pending)
}

// Send writes one packet to its stable channel index.
func (pool *Pool) Send(packet []byte, index uint8) error {
	if int(index) >= len(pool.channels) {
		return errors.New("VNet channel index is out of range")
	}
	err := pool.writers[index].Send(packet)
	if err != nil {
		_ = pool.Close()
	}
	return err
}

// RunReaders calls handler concurrently across channels. Each packet is
// borrowed only for the duration of its handler call.
func (pool *Pool) RunReaders(handler func([]byte) error) error {
	errorsChannel := make(chan error, len(pool.channels))
	for _, connection := range pool.channels {
		go func(channel net.Conn) {
			reader := NewPacketReader(channel, pool.spec.MTU)
			for {
				packet, err := reader.Read()
				if err == nil {
					err = handler(packet)
				}
				if err != nil {
					errorsChannel <- err
					return
				}
			}
		}(connection)
	}
	err := <-errorsChannel
	pool.Close()
	for remaining := 1; remaining < len(pool.channels); remaining++ {
		<-errorsChannel
	}
	return err
}

// Close closes every channel in the pool exactly once.
func (pool *Pool) Close() error {
	err := pool.stop()
	pool.writersDone.Wait()
	return err
}

func (pool *Pool) stop() error {
	var result error
	pool.closeOnce.Do(func() {
		pool.queueMutex.Lock()
		close(pool.done)
		pool.queueMutex.Unlock()
		for _, connection := range pool.channels {
			result = errors.Join(result, connection.Close())
		}
	})
	return result
}

// MatchesSession checks the immutable owner of an outbound pool.
func (pool *Pool) MatchesSession(sessionID string, generation uint64) bool {
	return generation != 0 && pool.spec.SessionID == sessionID && pool.spec.PoolGeneration == generation
}

func bindingMatchesPool(
	binding protocol.BindVNetChannel,
	spec PoolSpec,
	authenticationContext authentication.Context,
) bool {
	return binding.ClientID == spec.ClientID && binding.SessionID == spec.SessionID &&
		binding.TransportGeneration == spec.TransportGeneration && binding.VirtualIP == spec.VirtualIP &&
		binding.PoolGeneration == spec.PoolGeneration && binding.ChannelCount == spec.ChannelCount &&
		authenticationContext == spec.Authentication
}

func activatePendingPool(pending *pendingPool) *Pool {
	channels := make([]net.Conn, len(pending.channels))
	writers := make([]*PacketWriter, len(channels))
	for index := range pending.channels {
		channels[index] = pending.channels[index].connection
		writers[index] = NewPacketWriter(context.Background(), channels[index], pending.spec.MTU, pending.spec.WriteTimeout)
	}
	pool := &Pool{
		queueCounters: pending.queueCounters,
		spec:          pending.spec,
		channels:      channels,
		writers:       writers,
		done:          pending.done,
	}
	if pool.queueCounters == nil {
		pool.queueCounters = new(packetQueueCounters)
	}
	pool.startWriters()
	return pool
}

func closePendingPool(pending *pendingPool) {
	if pending == nil {
		return
	}
	pending.closeOnce.Do(func() {
		if pending.timer != nil {
			pending.timer.Stop()
		}
		close(pending.done)
		for _, channel := range pending.channels {
			if channel.connection != nil {
				channel.connection.Close()
			}
		}
	})
}
