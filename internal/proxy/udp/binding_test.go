package udp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/protocol"
)

func TestAssociationIdleDecisionRechecksActivityAndPreservesReplacement(t *testing.T) {
	source := netip.MustParseAddrPort("192.0.2.1:1234")
	binding := &Binding{context: context.Background(), configuration: config.DefaultUDPConfig(),
		associations: make(map[netip.AddrPort]*association)}
	current := newAssociation(binding, source, link.Target{}, nil)
	defer current.Close()
	binding.associations[source] = current
	cutoff := time.Now().Add(-time.Second)
	current.lastActivity = cutoff.Add(-time.Second)
	// Activity arrives after the sweep took its candidate snapshot.
	current.touch()
	current.closeIfIdle(cutoff)
	if current.context.Err() != nil || binding.associations[source] != current {
		t.Fatal("stale sweep closed a refreshed association")
	}
	current.lastActivity = cutoff
	replacement := newAssociation(binding, source, link.Target{}, nil)
	defer replacement.Close()
	binding.associations[source] = replacement
	current.closeIfIdle(cutoff)
	if current.context.Err() == nil || binding.associations[source] != replacement {
		t.Fatal("idle retirement failed or removed a replacement")
	}
	current.touch()
	if !current.closing || !current.lastActivity.Equal(cutoff) {
		t.Fatal("late activity revived the closed association")
	}
}

func TestAssociationCopiesOnlyAdmittedPayload(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxQueuedDatagramsPerAssociation = 1
	limiter := NewLimiter(configuration)
	lease, ok := limiter.Acquire("client", "proxy", netip.MustParseAddr("192.0.2.1"), time.Now())
	if !ok {
		t.Fatal("lease rejected")
	}
	defer lease.Close()
	association := &association{lease: lease, queue: NewDatagramQueue(1, lease)}
	payload := []byte("original")
	if association.enqueue(payload) != enqueueAccepted {
		t.Fatal("first packet rejected")
	}
	payload[0] = 'X'
	if allocations := testing.AllocsPerRun(100, func() { association.enqueue(payload) }); allocations != 0 {
		t.Fatalf("full queue allocated: %v", allocations)
	}
	queued := (<-association.queue.Packets()).Payload()
	if string(queued) != "original" {
		t.Fatalf("borrowed payload retained: %q", queued)
	}
	lease.ReleaseQueue(len(queued))
}

func TestAssociationRetainsCapacityUntilTasksFinish(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	limiter := NewLimiter(configuration)
	source := netip.MustParseAddrPort("192.0.2.1:1234")
	lease, ok := limiter.Acquire("client", "proxy", source.Addr(), time.Now())
	if !ok {
		t.Fatal("lease rejected")
	}
	binding := &Binding{context: context.Background(), configuration: configuration,
		associations: make(map[netip.AddrPort]*association)}
	current := newAssociation(binding, source, link.Target{}, lease)
	binding.waitGroup.Add(1)
	binding.associations[source] = current
	current.Close()
	if limiter.SnapshotStats().Associations != 1 {
		t.Fatal("cancellation returned live task capacity")
	}
	current.finish()
	if limiter.SnapshotStats().Associations != 1 {
		t.Fatal("pending control write lost its capacity")
	}
	current.complete(true)
	binding.waitGroup.Wait()
	if limiter.SnapshotStats().Associations != 0 {
		t.Fatal("finished task retained capacity")
	}
}

func TestBindingCloseCompletesAfterBindResponseFailure(t *testing.T) {
	broker := link.NewBroker(context.Background())
	defer broker.Close()
	serverControl, clientControl := net.Pipe()
	defer serverControl.Close()
	defer clientControl.Close()
	configuration := config.DefaultUDPConfig()
	limiter := NewLimiter(configuration)
	target := link.Target{
		ClientID: "client", SessionID: "session", BindingName: "proxy",
		BindingID: "binding", TrafficType: link.TrafficTypeUDP,
		Writer: control.NewWriter(serverControl),
	}
	binding := NewBinding(context.Background(), configuration, nil, broker, limiter, nil,
		func() (link.Target, error) { return target, nil })
	binding.HandleDatagram(netip.MustParseAddrPort("192.0.2.1:1234"), []byte("queued"))
	clientControl.SetReadDeadline(time.Now().Add(time.Second))
	envelope, err := protocol.ReadControl(clientControl)
	if err != nil {
		t.Fatal(err)
	}
	var offer protocol.OpenLink
	if err := protocol.DecodePayload(envelope, &offer); err != nil {
		t.Fatal(err)
	}
	serverData, clientData := net.Pipe()
	defer serverData.Close()
	clientData.Close()
	err = broker.Bind(context.Background(), serverData, protocol.BindLink{
		Direction: protocol.LinkDirectionProxy,
		ClientID:  target.ClientID, SessionID: target.SessionID,
		ProxyType: protocol.ProxyTypeUDP, BindingID: target.BindingID,
		LinkID: offer.LinkID, Ticket: offer.Ticket,
	}, authentication.Context{})
	if err == nil {
		t.Fatal("closed data stream was accepted")
	}
	done := make(chan struct{})
	go func() { binding.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("binding shutdown waited forever for an undelivered stream")
	}
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()
	if limiter.total != 0 || limiter.pending != 0 || limiter.queuedBytes.Load() != 0 {
		t.Fatalf("association retained capacity: total=%d pending=%d queued=%d",
			limiter.total, limiter.pending, limiter.queuedBytes.Load())
	}
}

func TestEndpointUnexpectedSocketFailureStopsWorkers(t *testing.T) {
	endpoint, err := Listen(t.Context(), logging.New("test"), "127.0.0.1:0", nil, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	failed := make(chan struct{})
	endpoint.Start(func() { close(failed) })
	_ = endpoint.connection.Close()
	select {
	case <-failed:
	case <-time.After(time.Second):
		t.Fatal("endpoint did not report failure")
	}
	if endpoint.context.Err() == nil {
		t.Fatal("summary loop still active")
	}
}

func TestExpiredAssociationRejectsEnqueueBeforeLeaseRelease(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	limiter := NewLimiter(configuration)
	lease, ok := limiter.AcquireWithoutSource("client", "proxy", time.Now())
	if !ok {
		t.Fatal("lease rejected")
	}
	defer lease.Close()
	binding := &Binding{context: t.Context(), configuration: configuration}
	current := newAssociation(binding, netip.AddrPort{}, link.Target{}, lease)
	current.closeIfIdle(current.lastActivity)
	if current.enqueue([]byte("late")) != enqueueExpired || len(current.queue.Packets()) != 0 {
		t.Fatal("expired association accepted a datagram while its lease was still live")
	}
}

func TestIdleHandoffRechecksAdmissionWithoutReleasingOldLease(t *testing.T) {
	for _, limit := range []int{1, 2} {
		configuration := config.DefaultUDPConfig()
		configuration.MaxAssociations = limit
		limiter := NewLimiter(configuration)
		source := netip.MustParseAddrPort("192.0.2.1:1234")
		lease, ok := limiter.Acquire("client", "proxy", source.Addr(), time.Now())
		if !ok {
			t.Fatal("initial lease rejected")
		}
		broker := link.NewBroker(t.Context())
		resolved := 0
		target := link.Target{ClientID: "client", BindingName: "proxy", Writer: control.NewWriter(io.Discard)}
		binding := NewBinding(t.Context(), configuration, nil, broker, limiter, nil, func() (link.Target, error) {
			resolved++
			return target, nil
		})
		// Model the instant between the idle decision and address removal.
		old := newAssociation(binding, source, target, lease)
		old.closing, old.expired = true, true
		binding.mutex.Lock()
		binding.associations[source] = old
		binding.mutex.Unlock()
		binding.HandleDatagram(source, []byte("next"))
		binding.mutex.Lock()
		next := binding.associations[source]
		binding.mutex.Unlock()
		if resolved != 1 || len(old.queue.Packets()) != 0 || old.context.Err() == nil {
			t.Error("stale packet was not re-admitted exactly once")
		}
		if limit == 1 && next != nil {
			t.Error("old lease did not constrain replacement")
		}
		if limit == 2 && (next == nil || next == old || len(next.queue.Packets()) != 1) {
			t.Error("replacement did not receive the packet")
		}
		binding.Close()
		broker.Close()
		lease.Close()
		if stats := limiter.SnapshotStats(); stats != (Stats{}) {
			t.Fatalf("handoff retained resources: %+v", stats)
		}
	}
}

func TestQueuedDatagramOwnershipAndOverflow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		limiter := NewLimiter(config.DefaultUDPConfig())
		lease, ok := limiter.AcquireWithoutSource("client", "proxy", time.Now())
		if !ok {
			t.Fatal("lease rejected")
		}
		defer lease.Close()
		queue := NewDatagramQueue(1, lease)
		dequeue := func() QueuedDatagram {
			packet := <-queue.Packets()
			lease.ReleaseQueue(len(packet.Payload()))
			return packet
		}
		if !queue.Enqueue([]byte("first")) || queue.Enqueue([]byte("overflow")) {
			t.Fatal("queue did not enforce its packet limit")
		}
		local, remote := net.Pipe()
		defer local.Close()
		defer remote.Close()
		first := dequeue()
		done := make(chan error, 1)
		go func() { done <- first.Write(local, 8192) }()
		synctest.Wait()
		if !queue.Enqueue([]byte("other")) || limiter.SnapshotStats().QueuedBytes != 5 {
			t.Fatal("in-flight frame retained budget or rejected a new packet")
		}
		payload, err := ReadDatagram(remote, 8192)
		if err != nil || string(payload) != "first" {
			t.Fatalf("in-flight data changed: %q, %v", payload, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		second := dequeue()
		if string(second.Payload()) != "other" {
			t.Fatal("queued data changed")
		}
		if !queue.Enqueue(nil) {
			t.Fatal("empty datagram rejected")
		}
		empty := dequeue()
		if len(empty.Payload()) != 0 || &empty.frame[0] != &first.frame[0] {
			t.Fatal("completed frame was not reused for an empty datagram")
		}
		if !queue.Enqueue(make([]byte, maxReusablePayload+1)) {
			t.Fatal("large datagram rejected")
		}
		if err := dequeue().Write(io.Discard, 8192); err != nil || queue.spare != nil {
			t.Fatalf("oversized spare retained: %v", err)
		}
		if err := second.Write(stalledDatagramWriter{}, 8192); !errors.Is(err, io.ErrNoProgress) || queue.spare != nil {
			t.Fatal("failed write returned storage")
		}
		if limiter.SnapshotStats().QueuedBytes != 0 {
			t.Fatal("queue retained byte reservations")
		}
	})
}

func TestBindingRestartsSweepAfterIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		configuration := config.DefaultUDPConfig()
		configuration.AssociationIdleTimeout = time.Second
		limiter := NewLimiter(configuration)
		broker := link.NewBroker(t.Context())
		defer broker.Close()
		binding := NewBinding(t.Context(), configuration, nil, broker, limiter, nil, func() (link.Target, error) {
			return link.Target{ClientID: "client", BindingName: "proxy", Writer: control.NewWriter(io.Discard)}, nil
		})
		defer binding.Close()
		sweeping := func() bool {
			binding.mutex.Lock()
			defer binding.mutex.Unlock()
			return binding.sweeping
		}
		for range 2 {
			synctest.Wait()
			if sweeping() || limiter.SnapshotStats().Associations != 0 {
				t.Fatal("idle binding retained scanning or association state")
			}
			binding.HandleDatagram(netip.MustParseAddrPort("192.0.2.1:1234"), []byte("data"))
			synctest.Wait()
			if !sweeping() || limiter.SnapshotStats().Associations != 1 {
				t.Fatal("binding failed to restart scanning")
			}
			time.Sleep(2 * time.Second)
		}
	})
}
