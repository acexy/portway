// Package link coordinates logical data links independently of proxy protocols.
package link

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
	ticketDigest    [sha256.Size]byte
	expiresAt       time.Time
	timer           *time.Timer
	writingOpen     bool
	cancelAfterOpen bool
	onCancel        func(string)
	ready           chan linkOpenResult
	handler         func(context.Context, string, net.Conn) error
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

func (broker *Broker) ServeStream(
	target Target,
	onCancel func(string),
	handler func(context.Context, string, net.Conn) error,
) (string, error) {
	return broker.request(target, onCancel, nil, handler)
}

// ServeStreamAsync reserves capacity before dispatching a bounded control write.
// The send slot remains owned until Write returns, even if the link is cancelled.
func (broker *Broker) ServeStreamAsync(
	target Target,
	onCancel func(string),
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
	offer, err := broker.createPending(target, onCancel, nil, handler, nil)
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
	handler func(context.Context, string, net.Conn) error,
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
	ready := make(chan linkOpenResult, 1)
	linkID, err := broker.request(target, nil, ready, nil)
	if err != nil {
		return nil, err
	}
	select {
	case result := <-ready:
		return result.connection, result.err
	case <-ctx.Done():
		// Binding may already have promoted the link while its result is
		// still in flight. Cancellation must also close that active stream.
		broker.cancelAny(linkID, ctx.Err())
		return nil, ctx.Err()
	}
}

func (broker *Broker) request(
	target Target,
	onCancel func(string),
	ready chan linkOpenResult,
	handler func(context.Context, string, net.Conn) error,
) (string, error) {
	target.Direction = protocol.LinkDirectionProxy
	offer, err := broker.createPending(target, onCancel, ready, handler, nil)
	if err != nil {
		return "", err
	}
	return offer.LinkID, broker.sendOpen(offer)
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

// SetIdleReclaimer installs the process HTTP pool owner. Reclamation never
// runs under the broker lock, since closing a pooled link returns its quota.
func (broker *Broker) SetIdleReclaimer(reclaim func(clientID string, available func() bool)) {
	broker.mutex.Lock()
	broker.reclaimIdle = reclaim
	broker.mutex.Unlock()
}

// Keep the captured target off the normal admission path.
func (broker *Broker) reclaimCapacity(target Target, limit capacityState, reclaim func(string, func() bool)) bool {
	clientID := target.ClientID
	if limit == capacityGlobal {
		clientID = ""
	}
	reclaim(clientID, func() bool {
		broker.mutex.Lock()
		defer broker.mutex.Unlock()
		return broker.capacityLocked(target) != limit
	})
	// Avoid generating credentials when no idle pool could free a slot.
	// The final insertion still needs its own check against concurrent offers.
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	return !broker.limitReachedLocked(target)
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

	linkID, ticket, digest, err := newBrokerLinkCredentials()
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

func (broker *Broker) Bind(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindLink,
	authenticationContext authentication.Context,
) error {
	return broker.BindWithActivation(
		ctx,
		connection,
		binding,
		authenticationContext,
		nil,
	)
}

// BindWithActivation binds a data stream and reports when the stream has
// atomically consumed its Pending Link and entered the Active set.
func (broker *Broker) BindWithActivation(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindLink,
	authenticationContext authentication.Context,
	onActivated func(),
) error {
	return broker.BindGuarded(ctx, connection, binding, authenticationContext, onActivated, nil)
}

// BindGuarded releases the publication barrier before any I/O or callbacks.
func (broker *Broker) BindGuarded(
	ctx context.Context,
	connection net.Conn,
	binding protocol.BindLink,
	authenticationContext authentication.Context,
	onActivated func(),
	guard authentication.BindingGuard,
) error {
	ticket, err := base64.RawURLEncoding.DecodeString(binding.Ticket)
	if err != nil || len(ticket) != 32 {
		return broker.rejectBinding(connection, binding.LinkID, protocol.LinkErrorInvalidBinding)
	}
	digest := sha256.Sum256(ticket)
	release, err := guard.Enter()
	if err != nil {
		return err
	}
	broker.mutex.Lock()
	pending := broker.pending[binding.LinkID]
	if pending != nil && !time.Now().Before(pending.expiresAt) {
		broker.removePendingLocked(pending)
		broker.mutex.Unlock()
		release()
		pending.finishCancellation(context.DeadlineExceeded)
		return broker.rejectBinding(connection, binding.LinkID, protocol.LinkErrorInvalidBinding)
	}
	if pending == nil ||
		pending.target.ClientID != binding.ClientID ||
		pending.target.SessionID != binding.SessionID ||
		pending.target.TrafficType != TrafficType(binding.ProxyType) ||
		pending.target.BindingID != binding.BindingID ||
		pending.target.Authentication != authenticationContext ||
		(binding.Direction != protocol.LinkDirectionProxy && binding.Direction != protocol.LinkDirectionForward) ||
		pending.target.Direction != binding.Direction ||
		subtle.ConstantTimeCompare(digest[:], pending.ticketDigest[:]) != 1 {
		broker.mutex.Unlock()
		release()
		return broker.rejectBinding(connection, binding.LinkID, protocol.LinkErrorInvalidBinding)
	}
	broker.removePendingLocked(pending)
	pending.timer.Stop()
	linkContext, cancelLink := context.WithCancel(ctx)
	managed := newManagedLinkConnection(connection)
	managed.cancel = cancelLink
	if pending.ready != nil {
		// Pool eviction must return quota before another dial retries admission.
		id := binding.LinkID
		managed.release = func() { broker.finish(id) }
	}
	broker.active[binding.LinkID] = &brokerActiveLink{
		target:     pending.target,
		connection: managed,
	}
	broker.incrementActiveLocked(pending.target)
	broker.mutex.Unlock()
	release()
	if pending.ready == nil {
		defer broker.finish(binding.LinkID)
	}
	defer managed.Close()
	stopContextClose := context.AfterFunc(linkContext, func() { managed.Close() })
	defer stopContextClose()
	// Promotion consumes the timer, so pre-delivery failures must notify the
	// original owner explicitly. No handler or ready receiver owns the stream yet.
	failDelivery := func(err error) error {
		managed.Close()
		if pending.onCancel != nil {
			pending.onCancel(binding.LinkID)
		}
		if pending.ready != nil {
			pending.ready <- linkOpenResult{err: err}
		}
		return err
	}
	if pending.handlerFactory != nil {
		handler, cleanup, prepareError := pending.handlerFactory(linkContext)
		if cleanup != nil {
			defer cleanup()
		}
		if prepareError != nil {
			code := protocol.LinkErrorLocalDialFailed
			if pending.target.Direction == protocol.LinkDirectionForward {
				code = protocol.LinkErrorTargetDialFailed
			}
			rejectionError := broker.rejectBinding(
				connection,
				binding.LinkID,
				code,
			)
			return failDelivery(fmt.Errorf("prepare data link target: %w: %v", rejectionError, prepareError))
		}
		pending.handler = handler
	}
	if onActivated != nil {
		onActivated()
	}

	if err := protocol.WriteControl(connection, protocol.MessageBindResult, protocol.BindResult{
		LinkID: binding.LinkID,
		Status: protocol.LinkStatusAccepted,
	}); err != nil {
		return failDelivery(err)
	}
	if err := connection.SetDeadline(time.Time{}); err != nil {
		return failDelivery(err)
	}
	if err := linkContext.Err(); err != nil {
		return failDelivery(err)
	}
	if pending.target.Reservation != nil {
		pending.target.Reservation.Activate()
	}

	if pending.handler != nil {
		err = pending.handler(linkContext, binding.LinkID, managed)
		managed.Close()
	} else {
		pending.ready <- linkOpenResult{connection: managed}
		select {
		case <-managed.done:
		case <-ctx.Done():
			managed.Close()
		}
	}
	return err
}

func (broker *Broker) rejectBinding(
	connection net.Conn,
	linkID string,
	code protocol.LinkErrorCode,
) error {
	_ = protocol.WriteControl(connection, protocol.MessageBindResult, protocol.BindResult{
		LinkID: linkID,
		Status: protocol.LinkStatusRejected,
		Error:  &code,
	})
	return fmt.Errorf("bind data link: %s", code)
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
	broker.cancelMatching(linkID, err, nil)
}

func (broker *Broker) cancelMatching(linkID string, err error, allowed func(Target) bool) {
	broker.mutex.Lock()
	active := broker.active[linkID]
	if active != nil {
		if allowed != nil && !allowed(active.target) {
			broker.mutex.Unlock()
			return
		}
		broker.mutex.Unlock()
		active.connection.Close()
		return
	}
	pending := broker.pending[linkID]
	if pending == nil || (allowed != nil && !allowed(pending.target)) {
		broker.mutex.Unlock()
		return
	}
	broker.removePendingLocked(pending)
	broker.mutex.Unlock()
	pending.finishCancellation(err)
	broker.queueCancellation(pending)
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
	if pending.target.Direction == protocol.LinkDirectionForward {
		broker.notifyCancellation(pending.target, pending.linkID)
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

// CancelLink cancels one pending or active Link by identifier.
func (broker *Broker) CancelLink(linkID string) {
	broker.cancelAny(linkID, context.Canceled)
}

// CancelForwardLink only cancels resources owned by the authenticated caller.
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

func (broker *Broker) finish(linkID string) {
	broker.mutex.Lock()
	active := broker.active[linkID]
	if active != nil {
		delete(broker.active, linkID)
		broker.decrementActiveLocked(active.target)
	}
	broker.mutex.Unlock()
	if active != nil && active.target.Reservation != nil {
		active.target.Reservation.Close()
	}
}

type capacityState uint8

const (
	capacityAvailable capacityState = iota
	capacityBlocked
	capacityClient
	capacityGlobal
)

func (broker *Broker) limitReachedLocked(target Target) bool {
	return broker.capacityLocked(target) != capacityAvailable
}

func (broker *Broker) capacityLocked(target Target) capacityState {
	pending := broker.pendingClients[target.ClientID]
	key := brokerBindingKey(target)
	binding := broker.pendingBindings[key]
	if broker.closed || len(broker.pending) >= maxPending || pending >= maxPendingPerClient ||
		binding >= maxPendingPerProxy || binding+broker.activeBindings[key] >= maxActivePerProxy {
		return capacityBlocked
	}
	total := pending + broker.activeClients[target.ClientID]
	if target.MaxActiveLinks > 0 {
		forwardPending := broker.forwardPendingByClient[target.ClientID]
		forward := forwardPending + broker.forwardActiveByClient[target.ClientID]
		if target.Direction == protocol.LinkDirectionForward {
			if forward >= target.MaxActiveLinks {
				return capacityBlocked
			}
		} else if total-forward >= target.MaxActiveLinks {
			// Idle HTTP links cannot free quota reserved by pending offers.
			if pending-forwardPending >= target.MaxActiveLinks {
				return capacityBlocked
			}
			return capacityClient
		}
	}
	if total >= maxActivePerClient {
		return capacityClient
	}
	if len(broker.pending)+len(broker.active) >= maxActive {
		return capacityGlobal
	}
	return capacityAvailable
}

func (broker *Broker) incrementPendingLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardPending++
		broker.forwardPendingByClient[target.ClientID]++
	}
	broker.pendingClients[target.ClientID]++
	broker.pendingBindings[brokerBindingKey(target)]++
}

func (broker *Broker) decrementPendingLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardPending--
		decrementBrokerCount(broker.forwardPendingByClient, target.ClientID)
	}
	decrementBrokerCount(broker.pendingClients, target.ClientID)
	decrementBrokerCount(broker.pendingBindings, brokerBindingKey(target))
}

func (broker *Broker) incrementActiveLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardActive++
		broker.forwardActiveByClient[target.ClientID]++
	}
	broker.activeClients[target.ClientID]++
	broker.activeBindings[brokerBindingKey(target)]++
}

func (broker *Broker) decrementActiveLocked(target Target) {
	if target.Direction == protocol.LinkDirectionForward {
		broker.forwardActive--
		decrementBrokerCount(broker.forwardActiveByClient, target.ClientID)
	}
	decrementBrokerCount(broker.activeClients, target.ClientID)
	decrementBrokerCount(broker.activeBindings, brokerBindingKey(target))
}

type bindingKey struct {
	clientID string
	name     string
}

func brokerBindingKey(target Target) bindingKey {
	return bindingKey{target.ClientID, target.BindingName}
}

func decrementBrokerCount[K comparable](counts map[K]int, key K) {
	if counts[key] <= 1 {
		delete(counts, key)
		return
	}
	counts[key]--
}

func newBrokerLinkCredentials() (string, string, [sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	linkID, err := control.NewID()
	if err != nil {
		return "", "", digest, err
	}
	ticketBytes := make([]byte, 32)
	if _, err := rand.Read(ticketBytes); err != nil {
		return "", "", digest, err
	}
	return linkID,
		base64.RawURLEncoding.EncodeToString(ticketBytes),
		sha256.Sum256(ticketBytes),
		nil
}

type managedLinkConnection struct {
	net.Conn
	once    sync.Once
	done    chan struct{}
	cancel  context.CancelFunc
	release func()
}

func newManagedLinkConnection(connection net.Conn) *managedLinkConnection {
	return &managedLinkConnection{Conn: connection, done: make(chan struct{})}
}

func (connection *managedLinkConnection) Close() error {
	var err error
	connection.once.Do(func() {
		if connection.cancel != nil {
			connection.cancel()
		}
		err = connection.Conn.Close()
		if connection.release != nil {
			connection.release()
		}
		close(connection.done)
	})
	return err
}

func (connection *managedLinkConnection) CloseWrite() error {
	closeWriter, ok := connection.Conn.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("link connection does not support half-close")
	}
	return closeWriter.CloseWrite()
}
