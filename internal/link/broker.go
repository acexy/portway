// Package link coordinates logical data links independently of proxy protocols.
package link

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

// ErrCapacityReached reports that the bounded Link broker cannot accept another Link.
var ErrCapacityReached = errors.New("link capacity reached")

// TrafficType identifies direction-independent Link payload semantics.
type TrafficType string

const (
	TrafficTypeTCP  TrafficType = "tcp"
	TrafficTypeHTTP TrafficType = "http"
	TrafficTypeUDP  TrafficType = "udp"
)

// Target identifies the authenticated owner and proxy binding of one link.
type Target struct {
	ClientID        string
	SessionID       string
	BindingName     string
	TrafficType     TrafficType
	BindingID       string
	Writer          *control.Writer
	MaxDatagramSize int
	WriteTimeout    time.Duration
	Authentication  authentication.Context
	MaxActiveLinks  int
	Direction       protocol.LinkDirection
	Reservation     Reservation
}

// Reservation owns protocol capacity from Offer through stream cleanup.
// Implementations must support idempotent Close and concurrent Activate/Close.
type Reservation interface {
	Activate()
	Close()
}

// StreamHandler handles one authenticated active Link.
type StreamHandler func(context.Context, string, net.Conn) error

// StreamHandlerFactory transfers prepared resources to the broker. Cleanup runs
// even if preparation or Bind delivery fails, before capacity is released.
type StreamHandlerFactory func(context.Context) (StreamHandler, func(), error)

type brokerPendingLink struct {
	target          Target
	linkID          string
	ticketDigest    authentication.TicketDigest
	expiresAt       time.Time
	timer           *time.Timer
	writingOpen     bool
	cancelAfterOpen bool
	onCancel        func(string)
	ready           chan linkOpenResult
	handler         StreamHandler
	handlerFactory  StreamHandlerFactory
}

type brokerActiveLink struct {
	target     Target
	connection *managedLinkConnection
}

type linkOpenResult struct {
	connection net.Conn
	err        error
}

// Stats is a low-cardinality snapshot of logical link state.
type Stats struct {
	Pending        int
	Active         int
	ForwardPending int
	ForwardActive  int
}

// SnapshotStats returns aggregate link counts.
func (broker *Broker) SnapshotStats() Stats {
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	return Stats{
		Pending: len(broker.pending), Active: len(broker.active),
		ForwardPending: broker.forwardPending, ForwardActive: broker.forwardActive,
	}
}

// Broker owns pending and active logical data links.
type Broker struct {
	mutex                  sync.Mutex
	reclaimIdle            func(string, func() bool)
	forwardPending         int
	forwardActive          int
	pending                map[string]*brokerPendingLink
	active                 map[string]*brokerActiveLink
	pendingClients         map[string]int
	pendingBindings        map[bindingKey]int
	activeClients          map[string]int
	activeBindings         map[bindingKey]int
	forwardPendingByClient map[string]int
	forwardActiveByClient  map[string]int
	closed                 bool
	closeOnce              sync.Once
	sendSlots              chan struct{}
	sendWaitGroup          sync.WaitGroup
}

// NewBroker creates a link broker.
func NewBroker(ctx context.Context) *Broker {
	broker := &Broker{
		pending:                make(map[string]*brokerPendingLink),
		active:                 make(map[string]*brokerActiveLink),
		pendingClients:         make(map[string]int),
		pendingBindings:        make(map[bindingKey]int),
		activeClients:          make(map[string]int),
		activeBindings:         make(map[bindingKey]int),
		forwardPendingByClient: make(map[string]int),
		forwardActiveByClient:  make(map[string]int),
		sendSlots:              make(chan struct{}, maxPending),
	}
	context.AfterFunc(ctx, broker.Close)
	return broker
}

// ServeStreamAsync reserves capacity before dispatching a bounded control write.
// The send slot remains owned until Write returns, even if the link is cancelled.
func (broker *Broker) ServeStreamAsync(
	target Target,
	onCancel func(string),
	handler StreamHandler,
) (string, error) {
	return broker.requestAsync(target, onCancel, nil, handler)
}

func (broker *Broker) requestAsync(
	target Target,
	onCancel func(string),
	ready chan linkOpenResult,
	handler StreamHandler,
) (string, error) {
	broker.mutex.Lock()
	if broker.closed {
		broker.mutex.Unlock()
		return "", ErrCapacityReached
	}
	select {
	case broker.sendSlots <- struct{}{}:
		broker.sendWaitGroup.Add(1)
	default:
		broker.mutex.Unlock()
		return "", ErrCapacityReached
	}
	broker.mutex.Unlock()
	releaseSend := func() {
		<-broker.sendSlots
		broker.sendWaitGroup.Done()
	}
	target.Direction = protocol.LinkDirectionProxy
	offer, err := broker.createPending(target, onCancel, ready, handler, nil)
	if err != nil {
		releaseSend()
		return "", err
	}
	go func() {
		defer releaseSend()
		_ = broker.sendOpen(offer)
	}()
	return offer.LinkID, nil
}

// OfferStream creates a client-originated pending Link without sending open_link.
func (broker *Broker) OfferStream(
	target Target,
	factory StreamHandlerFactory,
) (protocol.OpenLink, error) {
	return broker.createPending(target, nil, nil, nil, factory)
}

// ServeStreamContext requests one stream and cancels its pending or active
// state when the supplied context ends.
func (broker *Broker) ServeStreamContext(
	ctx context.Context,
	target Target,
	onCancel func(string),
	handler StreamHandler,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// The Broker owns and bounds control writers independently of association
	// lifetime. Once admitted, either cancellation or the stream handler owns
	// completion; a late control-write failure must not finish an active owner.
	linkID, err := broker.ServeStreamAsync(target, onCancel, handler)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() {
		broker.cancelAny(linkID, ctx.Err())
	})
	return nil
}

func (broker *Broker) OpenStream(ctx context.Context, target Target) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ready := make(chan linkOpenResult, 1)
	linkID, err := broker.requestAsync(target, nil, ready, nil)
	if err != nil {
		return nil, err
	}
	select {
	case result := <-ready:
		if result.connection != nil && ctx.Err() != nil {
			_ = result.connection.Close()
			return nil, ctx.Err()
		}
		return result.connection, result.err
	case <-ctx.Done():
		// Binding may already have promoted the link while its result is
		// still in flight. Cancellation must also close that active stream.
		broker.cancelAny(linkID, ctx.Err())
		return nil, ctx.Err()
	}
}

// The open sender owns any cancellation that races its write. This keeps the
// two frames ordered without blocking retirement or taking a second send slot.
func (broker *Broker) sendOpen(offer protocol.OpenLink) error {
	broker.mutex.Lock()
	pending := broker.pending[offer.LinkID]
	if pending == nil {
		broker.mutex.Unlock()
		return context.Canceled
	}
	pending.writingOpen = true
	broker.mutex.Unlock()

	err := pending.target.Writer.Write(protocol.MessageOpenLink, offer)
	broker.mutex.Lock()
	pending.writingOpen = false
	notify := pending.cancelAfterOpen && !broker.closed
	broker.mutex.Unlock()
	if err != nil {
		broker.cancel(offer.LinkID, false, err)
	} else if notify {
		broker.notifyCancellation(pending.target, offer.LinkID)
	}
	return err
}

func (broker *Broker) createPending(
	target Target,
	onCancel func(string),
	ready chan linkOpenResult,
	handler StreamHandler,
	handlerFactory StreamHandlerFactory,
) (protocol.OpenLink, error) {
	broker.mutex.Lock()
	limit, reclaim := broker.capacityLocked(target), broker.reclaimIdle
	broker.mutex.Unlock()
	if limit != capacityAvailable {
		if reclaim == nil || limit == capacityBlocked || !broker.reclaimCapacity(target, limit, reclaim) {
			return protocol.OpenLink{}, ErrCapacityReached
		}
	}

	linkID, err := control.NewID()
	if err != nil {
		return protocol.OpenLink{}, err
	}
	ticket, digest, err := authentication.NewTicket()
	if err != nil {
		return protocol.OpenLink{}, err
	}
	broker.mutex.Lock()
	if broker.limitReachedLocked(target) {
		broker.mutex.Unlock()
		return protocol.OpenLink{}, ErrCapacityReached
	}
	expiresAt := time.Now().Add(pendingTimeout)
	pending := &brokerPendingLink{
		target:         target,
		linkID:         linkID,
		ticketDigest:   digest,
		expiresAt:      expiresAt,
		onCancel:       onCancel,
		ready:          ready,
		handler:        handler,
		handlerFactory: handlerFactory,
	}
	broker.pending[linkID] = pending
	broker.incrementPendingLocked(target)
	pending.timer = time.AfterFunc(pendingTimeout, func() {
		broker.cancel(linkID, true, context.DeadlineExceeded)
	})
	broker.mutex.Unlock()

	return protocol.OpenLink{
		LinkID:          linkID,
		ProxyName:       target.BindingName,
		ProxyType:       protocol.ProxyType(target.TrafficType),
		BindingID:       target.BindingID,
		Ticket:          ticket,
		ExpiresAtUnixMS: expiresAt.UnixMilli(),
		MaxDatagramSize: uint32(target.MaxDatagramSize),
		WriteTimeoutMS:  uint32(target.WriteTimeout.Milliseconds()),
	}, nil
}

func (broker *Broker) cancel(linkID string, notify bool, err error) {
	broker.mutex.Lock()
	pending := broker.pending[linkID]
	if pending == nil {
		broker.mutex.Unlock()
		return
	}
	broker.removePendingLocked(pending)
	broker.mutex.Unlock()
	pending.finishCancellation(err)
	if notify {
		broker.queueCancellation(pending)
	}
}

func (broker *Broker) cancelAny(linkID string, err error) {
	if pending := broker.cancelMatching(linkID, err, nil); pending != nil {
		broker.queueCancellation(pending)
	}
}

// Only a locally initiated cancellation needs a notification to the peer.
func (broker *Broker) cancelMatching(linkID string, err error, allowed func(Target) bool) *brokerPendingLink {
	broker.mutex.Lock()
	active := broker.active[linkID]
	if active != nil {
		if allowed != nil && !allowed(active.target) {
			broker.mutex.Unlock()
			return nil
		}
		broker.mutex.Unlock()
		active.connection.Close()
		return nil
	}
	pending := broker.pending[linkID]
	if pending == nil || (allowed != nil && !allowed(pending.target)) {
		broker.mutex.Unlock()
		return nil
	}
	broker.removePendingLocked(pending)
	broker.mutex.Unlock()
	pending.finishCancellation(err)
	return pending
}

func (broker *Broker) notifyCancellation(target Target, linkID string) {
	if target.Writer == nil {
		return
	}
	if target.Direction == protocol.LinkDirectionForward {
		_ = target.Writer.Write(
			protocol.MessageCancelForwardLink,
			protocol.CancelForwardLink{LinkID: linkID},
		)
		return
	}
	_ = target.Writer.Write(protocol.MessageCancelLink, protocol.CancelLink{
		LinkID: linkID,
		Reason: "link_cancelled",
	})
}

func (broker *Broker) removePendingLocked(pending *brokerPendingLink) {
	delete(broker.pending, pending.linkID)
	broker.decrementPendingLocked(pending.target)
}

func (pending *brokerPendingLink) finishCancellation(err error) {
	pending.timer.Stop()
	if pending.target.Reservation != nil {
		pending.target.Reservation.Close()
	}
	if pending.onCancel != nil {
		pending.onCancel(pending.linkID)
	}
	if pending.ready != nil {
		pending.ready <- linkOpenResult{err: err}
	}
}

func (broker *Broker) CancelSession(clientID string, sessionID string) {
	broker.cancelLinks(func(target Target) bool {
		return target.ClientID == clientID && target.SessionID == sessionID
	}, context.Canceled)
}

func (broker *Broker) CancelBinding(bindingID string) {
	broker.CancelBindings([]string{bindingID})
}

// CancelBindings retires one publication batch in a single pass over the broker.
func (broker *Broker) CancelBindings(bindingIDs []string) {
	broker.DetachBindings(bindingIDs)()
}

// DetachBindings invalidates tickets during policy publication. The caller
// runs the returned network and owner cleanup after releasing its barrier.
func (broker *Broker) DetachBindings(bindingIDs []string) func() {
	switch len(bindingIDs) {
	case 0:
		return func() {}
	case 1:
		id := bindingIDs[0]
		return broker.detachLinks(func(target Target) bool { return target.BindingID == id }, context.Canceled)
	}
	removed := make(map[string]struct{}, len(bindingIDs))
	for _, id := range bindingIDs {
		removed[id] = struct{}{}
	}
	return broker.detachLinks(func(target Target) bool {
		_, found := removed[target.BindingID]
		return found
	}, context.Canceled)
}

// A nil selector closes admission and revokes all links in the same critical section.
func (broker *Broker) cancelLinks(matches func(Target) bool, err error) {
	broker.detachLinks(matches, err)()
}

func (broker *Broker) detachLinks(matches func(Target) bool, err error) func() {
	var pendingLinks []*brokerPendingLink
	var connections []*managedLinkConnection
	broker.mutex.Lock()
	if matches == nil {
		broker.closed = true
	}
	for _, pending := range broker.pending {
		if matches == nil || matches(pending.target) {
			broker.removePendingLocked(pending)
			pendingLinks = append(pendingLinks, pending)
		}
	}
	for _, active := range broker.active {
		if matches == nil || matches(active.target) {
			connections = append(connections, active.connection)
		}
	}
	broker.mutex.Unlock()
	if len(connections) == 0 && len(pendingLinks) == 0 {
		return func() {}
	}
	notify := matches != nil
	return func() {
		for _, connection := range connections {
			connection.Close()
		}
		for _, pending := range pendingLinks {
			pending.finishCancellation(err)
			// Forward revocation already cancels all offers for the binding
			// in control order. Do not race it with per-offer notifications.
			if notify && pending.target.Writer != nil && pending.target.Direction != protocol.LinkDirectionForward {
				broker.queueCancellation(pending)
			}
		}
	}
}

// Do not let a blocked control stream stall retirement or spawn unbounded work.
func (broker *Broker) queueCancellation(pending *brokerPendingLink) {
	if pending.target.Writer == nil {
		return
	}
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	if broker.closed {
		return
	}
	if pending.writingOpen {
		pending.cancelAfterOpen = true
		return
	}
	select {
	case broker.sendSlots <- struct{}{}:
		broker.sendWaitGroup.Go(func() {
			defer func() { <-broker.sendSlots }()
			broker.notifyCancellation(pending.target, pending.linkID)
		})
	default:
		// The client also bounds its pending lifetime independently.
	}
}

// CancelForwardLink handles a caller's cancellation or an unpublished offer.
// Neither case should send a cancel frame back to the requester.
func (broker *Broker) CancelForwardLink(clientID, sessionID, linkID string) {
	broker.cancelMatching(linkID, context.Canceled, func(target Target) bool {
		return target.ClientID == clientID && target.SessionID == sessionID &&
			target.Direction == protocol.LinkDirectionForward
	})
}

// ReportFailure retires only a pending link in the reporting direction.
func (broker *Broker) ReportFailure(clientID, sessionID string, direction protocol.LinkDirection, failure protocol.LinkFailed) {
	broker.mutex.Lock()
	pending := broker.pending[failure.LinkID]
	if pending == nil || pending.target.ClientID != clientID ||
		pending.target.SessionID != sessionID || pending.target.Direction != direction {
		broker.mutex.Unlock()
		return
	}
	broker.removePendingLocked(pending)
	broker.mutex.Unlock()
	pending.finishCancellation(errors.New(string(failure.Code)))
}

func (broker *Broker) Close() {
	broker.closeOnce.Do(func() {
		broker.cancelLinks(nil, net.ErrClosed)
	})
	broker.sendWaitGroup.Wait()
}
