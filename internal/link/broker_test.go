package link

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

type linkActivationWriter struct {
	activate func()
}

func (writer linkActivationWriter) Write(payload []byte) (int, error) {
	writer.activate()
	return len(payload), nil
}

func TestOpenStreamCancellationClosesLinkActivatedBeforeDelivery(t *testing.T) {
	broker := NewBroker(context.Background())
	defer broker.Close()
	connection, peer := net.Pipe()
	defer peer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := Target{ClientID: "client-a", SessionID: "session-a", TrafficType: TrafficTypeTCP}
	target.Writer = control.NewWriter(linkActivationWriter{activate: func() {
		broker.mutex.Lock()
		for linkID, pending := range broker.pending {
			// Simulate Bind promoting the pending link before publishing ready.
			delete(broker.pending, linkID)
			pending.timer.Stop()
			broker.decrementPendingLocked(pending.target)
			broker.active[linkID] = &brokerActiveLink{
				target: pending.target, connection: newManagedLinkConnection(connection),
			}
			broker.incrementActiveLocked(pending.target)
		}
		broker.mutex.Unlock()
		cancel()
	}})
	if _, err := broker.OpenStream(ctx, target); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if err := connection.SetDeadline(time.Now()); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("active connection survived OpenStream cancellation: %v", err)
	}
}

func TestBrokerAppliesPerClientActiveLinkLimit(t *testing.T) {
	broker := NewBroker(context.Background())
	target := Target{ClientID: "client-a", MaxActiveLinks: 1}
	broker.active["active"] = &brokerActiveLink{target: target}
	broker.incrementActiveLocked(target)
	if !broker.limitReachedLocked(target) {
		t.Fatal("per-client active Link limit was not applied")
	}
	if broker.limitReachedLocked(Target{ClientID: "client-b", MaxActiveLinks: 1}) {
		t.Fatal("one client's active Link limit affected another client")
	}
}

func TestBrokerSeparatesConfiguredProxyAndForwardLinkLimits(t *testing.T) {
	broker := NewBroker(context.Background())
	proxyTarget := Target{ClientID: "client-a", MaxActiveLinks: 1}
	forwardTarget := Target{
		ClientID: "client-a", MaxActiveLinks: 1, Direction: protocol.LinkDirectionForward,
	}
	broker.active["proxy-active"] = &brokerActiveLink{target: proxyTarget}
	broker.incrementActiveLocked(proxyTarget)
	if !broker.limitReachedLocked(proxyTarget) {
		t.Fatal("Proxy configured Link limit was not applied")
	}
	if broker.limitReachedLocked(forwardTarget) {
		t.Fatal("Proxy configured Link usage consumed the Forward configured limit")
	}
	broker.active["forward-active"] = &brokerActiveLink{target: forwardTarget}
	broker.incrementActiveLocked(forwardTarget)
	if !broker.limitReachedLocked(forwardTarget) {
		t.Fatal("Forward configured Link limit was not applied")
	}
}

func TestBrokerRejectsTicketFromDifferentAuthenticationGeneration(t *testing.T) {
	broker := NewBroker(context.Background())
	defer broker.Close()
	ticketBytes := []byte("ticket-with-at-least-32-random-bytes")
	ticket := base64.RawURLEncoding.EncodeToString(ticketBytes)
	current := authentication.Context{
		Mode:         authentication.ModeGoverned,
		ClientID:     "client-a",
		CredentialID: authentication.Selector("token-with-at-least-32-random-bytes"),
		Generation:   2,
	}
	broker.pending["link-a"] = &brokerPendingLink{
		target: Target{
			Direction:      protocol.LinkDirectionProxy,
			ClientID:       "client-a",
			SessionID:      "session-a",
			BindingName:    "proxy-a",
			TrafficType:    TrafficTypeTCP,
			BindingID:      "binding-a",
			Authentication: current,
		},
		linkID:       "link-a",
		ticketDigest: sha256.Sum256(ticketBytes),
		expiresAt:    time.Now().Add(time.Hour),
		timer:        time.NewTimer(time.Hour),
	}
	serverConnection, clientConnection := net.Pipe()
	defer serverConnection.Close()
	defer clientConnection.Close()
	result := make(chan error, 1)
	go func() {
		stale := current
		stale.Generation--
		result <- broker.Bind(context.Background(), serverConnection, protocol.BindLink{
			Direction: protocol.LinkDirectionProxy,
			ClientID:  "client-a",
			SessionID: "session-a",
			ProxyType: protocol.ProxyTypeTCP,
			BindingID: "binding-a",
			LinkID:    "link-a",
			Ticket:    ticket,
		}, stale)
	}()
	envelope, err := protocol.ReadControl(clientConnection)
	if err != nil {
		t.Fatal(err)
	}
	var bindingResult protocol.BindResult
	if err := protocol.DecodePayload(envelope, &bindingResult); err != nil {
		t.Fatal(err)
	}
	if bindingResult.Status != protocol.LinkStatusRejected {
		t.Fatalf("unexpected binding result: %+v", bindingResult)
	}
	if err := <-result; err == nil {
		t.Fatal("stale authentication generation was accepted")
	}
}

func TestBrokerRejectsExpiredTicketAndReleasesReservation(t *testing.T) {
	broker := NewBroker(context.Background())
	defer broker.Close()
	ticketBytes := make([]byte, 32)
	ticket := base64.RawURLEncoding.EncodeToString(ticketBytes)
	target := Target{ClientID: "client-a", BindingName: "proxy-a"}
	broker.pending["link-a"] = &brokerPendingLink{
		target:       target,
		linkID:       "link-a",
		ticketDigest: sha256.Sum256(ticketBytes),
		expiresAt:    time.Now().Add(-time.Second),
		timer:        time.NewTimer(time.Hour),
	}
	broker.incrementPendingLocked(target)

	serverConnection, clientConnection := net.Pipe()
	defer serverConnection.Close()
	defer clientConnection.Close()
	result := make(chan error, 1)
	go func() {
		result <- broker.Bind(context.Background(), serverConnection, protocol.BindLink{
			Direction: protocol.LinkDirectionProxy,
			ClientID:  "client-a", LinkID: "link-a", Ticket: ticket,
		}, authentication.Context{})
	}()
	if _, err := protocol.ReadControl(clientConnection); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err == nil {
		t.Fatal("expired ticket was accepted")
	}
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	if len(broker.pending) != 0 || len(broker.pendingClients) != 0 {
		t.Fatal("expired ticket retained its capacity reservation")
	}
}

func TestBrokerPendingLinksReserveActiveCapacity(t *testing.T) {
	broker := NewBroker(context.Background())
	target := Target{ClientID: "client-a", BindingName: "proxy-a"}
	broker.activeClients[target.ClientID] = maxActivePerClient - 1
	broker.pendingClients[target.ClientID] = 1
	if !broker.limitReachedLocked(target) {
		t.Fatal("pending Link did not reserve per-client active capacity")
	}
	broker.activeClients[target.ClientID] = 0
	broker.pendingClients[target.ClientID] = 0
	broker.activeBindings[brokerBindingKey(target)] = maxActivePerProxy - 1
	broker.pendingBindings[brokerBindingKey(target)] = 1
	if !broker.limitReachedLocked(target) {
		t.Fatal("pending Link did not reserve per-proxy active capacity")
	}
}

func TestBrokerMaintainsCapacityCountersAcrossBindLifecycle(t *testing.T) {
	broker := NewBroker(context.Background())
	defer broker.Close()
	serverControl, clientControl := net.Pipe()
	defer serverControl.Close()
	defer clientControl.Close()
	target := Target{
		ClientID: "client-a", SessionID: "session-a", BindingName: "proxy-a",
		TrafficType: TrafficTypeTCP, BindingID: "binding-a",
		Writer: control.NewWriter(serverControl),
	}
	handlerObserved := make(chan bool, 1)
	handlerLinkID := make(chan string, 1)
	requestResult := make(chan error, 1)
	go func() {
		_, err := broker.ServeStream(target, nil, func(_ context.Context, linkID string, _ net.Conn) error {
			broker.mutex.Lock()
			active := broker.activeClients[target.ClientID] == 1 &&
				broker.activeBindings[brokerBindingKey(target)] == 1 &&
				broker.pendingClients[target.ClientID] == 0
			broker.mutex.Unlock()
			handlerObserved <- active
			handlerLinkID <- linkID
			return nil
		})
		requestResult <- err
	}()
	envelope, err := protocol.ReadControl(clientControl)
	if err != nil {
		t.Fatal(err)
	}
	var open protocol.OpenLink
	if err := protocol.DecodePayload(envelope, &open); err != nil {
		t.Fatal(err)
	}
	if err := <-requestResult; err != nil {
		t.Fatal(err)
	}
	broker.mutex.Lock()
	pendingCounted := broker.pendingClients[target.ClientID] == 1 &&
		broker.pendingBindings[brokerBindingKey(target)] == 1
	broker.mutex.Unlock()
	if !pendingCounted {
		t.Fatal("pending Link counters were not incremented")
	}

	serverData, clientData := net.Pipe()
	defer serverData.Close()
	defer clientData.Close()
	bindResult := make(chan error, 1)
	activated := make(chan struct{}, 1)
	go func() {
		bindResult <- broker.BindWithActivation(
			context.Background(),
			serverData,
			protocol.BindLink{
				Direction: protocol.LinkDirectionProxy,
				ClientID:  target.ClientID, SessionID: target.SessionID,
				ProxyType: protocol.ProxyType(target.TrafficType), BindingID: target.BindingID,
				LinkID: open.LinkID, Ticket: open.Ticket,
			},
			authentication.Context{},
			func() { activated <- struct{}{} },
		)
	}()
	if _, err := protocol.ReadControl(clientData); err != nil {
		t.Fatal(err)
	}
	select {
	case <-activated:
	default:
		t.Fatal("Link activation callback was not invoked before binding completed")
	}
	if !<-handlerObserved {
		t.Fatal("pending and active Link counters did not transition atomically")
	}
	if observedLinkID := <-handlerLinkID; observedLinkID != open.LinkID {
		t.Fatalf("handler received Link ID %q, expected %q", observedLinkID, open.LinkID)
	}
	if err := <-bindResult; err != nil {
		t.Fatal(err)
	}
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	if len(broker.pendingClients) != 0 || len(broker.pendingBindings) != 0 ||
		len(broker.activeClients) != 0 || len(broker.activeBindings) != 0 {
		t.Fatal("Link capacity counters were not released")
	}
}

func TestBrokerParentContextReleasesPendingLinks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	broker := NewBroker(ctx)
	serverControl, clientControl := net.Pipe()
	defer serverControl.Close()
	defer clientControl.Close()
	cancelled := make(chan struct{}, 1)
	requestResult := make(chan error, 1)
	go func() {
		_, err := broker.ServeStream(
			Target{
				ClientID: "client-a", SessionID: "session-a", BindingName: "proxy-a",
				TrafficType: TrafficTypeTCP, BindingID: "binding-a",
				Writer: control.NewWriter(serverControl),
			},
			func(string) { cancelled <- struct{}{} },
			func(context.Context, string, net.Conn) error { return nil },
		)
		requestResult <- err
	}()
	if _, err := protocol.ReadControl(clientControl); err != nil {
		t.Fatal(err)
	}
	if err := <-requestResult; err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("parent context did not cancel the pending Link")
	}
	broker.mutex.Lock()
	defer broker.mutex.Unlock()
	if len(broker.pending) != 0 || len(broker.pendingClients) != 0 ||
		len(broker.pendingBindings) != 0 {
		t.Fatal("parent context cancellation retained pending Link state")
	}
}

func TestBrokerRevokesPendingBeforeOwnerCleanup(t *testing.T) {
	target := Target{ClientID: "client", SessionID: "session", BindingID: "binding"}
	for _, test := range []struct {
		name      string
		revoke    func(*Broker)
		remaining int
		reason    error
	}{
		{"binding", func(b *Broker) { b.CancelBinding(target.BindingID) }, 1, context.Canceled},
		{"session", func(b *Broker) { b.CancelSession(target.ClientID, target.SessionID) }, 1, context.Canceled},
		{"shutdown", (*Broker).Close, 0, net.ErrClosed},
	} {
		t.Run(test.name, func(t *testing.T) {
			broker := NewBroker(t.Context())
			defer broker.Close()
			other := Target{ClientID: target.ClientID, SessionID: "other", BindingID: "other"}
			if _, err := broker.createPending(other, nil, nil, nil, nil); err != nil {
				t.Fatal(err)
			}

			owner := target
			reservation := &testReservation{}
			owner.Reservation = reservation
			cancelled := make(map[string]bool)
			onCancel := func(id string) {
				if n := broker.SnapshotStats().Pending; n != test.remaining {
					t.Errorf("pending at cleanup = %d, want %d", n, test.remaining)
				}
				cancelled[id] = true
			}
			const count = 3
			results := make(chan linkOpenResult, count)
			for range count {
				if _, err := broker.createPending(owner, onCancel, results, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			test.revoke(broker)
			if len(cancelled) != count || reservation.closed.Load() != count || len(results) != count {
				t.Fatalf("callbacks = %d, releases = %d, results = %d", len(cancelled), reservation.closed.Load(), len(results))
			}
			for range count {
				if err := (<-results).err; !errors.Is(err, test.reason) {
					t.Fatalf("pending result = %v, want %v", err, test.reason)
				}
			}
		})
	}
}

func TestBatchCancellationAndPendingPressure(t *testing.T) {
	broker := NewBroker(t.Context())
	defer broker.Close()
	broker.SetIdleReclaimer(func(string, func() bool) {
		t.Fatal("pending pressure triggered idle eviction")
	})
	for index := range maxPendingPerProxy {
		id := "keep"
		if index%3 == 0 {
			id = "first"
		} else if index%3 == 1 {
			id = "second"
		}
		_, err := broker.OfferStream(Target{ClientID: "client", BindingName: "name", BindingID: id, Direction: protocol.LinkDirectionForward}, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := broker.OfferStream(Target{ClientID: "client", BindingName: "name"}, nil); !errors.Is(err, ErrCapacityReached) {
		t.Fatalf("unexpected admission error: %v", err)
	}
	broker.CancelBindings([]string{"first", "second", "first"})
	if stats := broker.SnapshotStats(); stats.Pending != maxPendingPerProxy/3 || stats.ForwardPending != stats.Pending {
		t.Fatalf("incorrect batch stats: %+v", stats)
	}
	broker.CancelBindings([]string{"keep"})
	if stats := broker.SnapshotStats(); stats != (Stats{}) {
		t.Fatalf("retained links: %+v", stats)
	}
}

func TestReclaimChecksCapacityBeforeRetry(t *testing.T) {
	broker := NewBroker(t.Context())
	defer broker.Close()
	target := Target{ClientID: "client", BindingName: "proxy", MaxActiveLinks: 1}
	first, err := broker.OfferStream(target, nil)
	if err != nil {
		t.Fatal(err)
	}
	broker.SetIdleReclaimer(func(string, func() bool) {
		t.Fatal("pending offers cannot be evicted")
	})
	if _, err := broker.OfferStream(target, nil); !errors.Is(err, ErrCapacityReached) {
		t.Fatalf("expected pending pressure, got %v", err)
	}
	broker.CancelLink(first.LinkID)
	broker.mutex.Lock()
	broker.incrementActiveLocked(target)
	broker.mutex.Unlock()
	broker.SetIdleReclaimer(func(id string, available func() bool) {
		if id != target.ClientID || available() {
			t.Fatal("unexpected capacity or quota scope")
		}
	})
	if _, err := broker.OfferStream(target, nil); !errors.Is(err, ErrCapacityReached) {
		t.Fatalf("expected saturated quota, got %v", err)
	}
	broker.SetIdleReclaimer(func(_ string, available func() bool) {
		broker.mutex.Lock()
		broker.decrementActiveLocked(target)
		broker.mutex.Unlock()
		if !available() {
			t.Fatal("capacity was not returned")
		}
	})
	if _, err := broker.OfferStream(target, nil); err != nil {
		t.Fatal(err)
	}
	if broker.SnapshotStats().Pending != 1 {
		t.Fatal("unexpected pending count after retry")
	}
}

func TestBindingGuardAndBatchCancellation(t *testing.T) {
	broker := NewBroker(t.Context())
	defer broker.Close()
	server, peer := net.Pipe()
	defer server.Close()
	defer peer.Close()
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	target := Target{ClientID: "client", SessionID: "session", BindingID: "binding",
		TrafficType: TrafficTypeTCP, Direction: protocol.LinkDirectionProxy, Writer: control.NewWriter(server)}
	offer, err := broker.createPending(target, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	binding := protocol.BindLink{ClientID: target.ClientID, SessionID: target.SessionID, LinkID: offer.LinkID,
		Ticket: offer.Ticket, ProxyType: protocol.ProxyTypeTCP, BindingID: target.BindingID, Direction: target.Direction}
	err = broker.BindGuarded(t.Context(), nil, binding, authentication.Context{}, nil,
		func() (func(), error) { return nil, net.ErrClosed })
	if err != net.ErrClosed || broker.SnapshotStats().Pending != 1 {
		t.Fatal("denied guard consumed a ticket")
	}
	retire := broker.DetachBindings([]string{target.BindingID})
	if broker.SnapshotStats().Pending != 0 {
		t.Fatal("ticket still live at publication")
	}
	retire()
	frame, err := protocol.ReadControl(peer)
	if err != nil || frame.Type != protocol.MessageCancelLink {
		t.Fatalf("cancel frame: %v %v", frame.Type, err)
	}
	var cancel protocol.CancelLink
	if err := protocol.DecodePayload(frame, &cancel); err != nil || cancel.LinkID != offer.LinkID {
		t.Fatal("wrong cancelled link")
	}
}

func TestBindRequiresExplicitDirection(t *testing.T) {
	broker := NewBroker(t.Context())
	defer broker.Close()
	target := Target{Direction: protocol.LinkDirectionProxy, TrafficType: TrafficTypeTCP}
	offer, err := broker.createPending(target, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	connection := &deliveryFailureConnection{}
	err = broker.Bind(t.Context(), connection, protocol.BindLink{LinkID: offer.LinkID,
		Ticket: offer.Ticket, ProxyType: protocol.ProxyTypeTCP}, authentication.Context{})
	if err == nil || broker.SnapshotStats().Pending != 1 {
		t.Fatal("omitted direction accepted")
	}
}
