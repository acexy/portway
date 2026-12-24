package udp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/acexy/portway/internal/config"
	proxyudp "github.com/acexy/portway/internal/proxy/udp"
)

func TestTargetDialRespectsExpiredDeadline(t *testing.T) {
	factory := TargetHandlerFactory("127.0.0.1:1", 0, config.DefaultUDPConfig(), func() bool { return true })
	handler, cleanup, err := factory(t.Context())
	if cleanup != nil {
		cleanup()
	}
	if handler != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired dial produced a handler or unexpected error: %v", err)
	}
}

func TestEndpointPreservesUDPAssociationDatagrams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	configuration := config.DefaultUDPConfig()
	configuration.MaxDatagramSize = 64
	configuration.MaxQueuedDatagramsPerAssociation = 4
	endpoint, err := Listen(
		ctx, "127.0.0.1:0", "client", "forward", configuration, proxyudp.NewLimiter(configuration),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	serveErrors := make(chan error, 1)
	go func() {
		serveErrors <- endpoint.Serve(func(association *Association) {
			select {
			case packet := <-association.Packets:
				payload := packet.Payload()
				association.ReleaseQueue(len(payload))
				_ = association.Write(association.Context, payload)
			case <-association.Context.Done():
			}
		})
	}()
	visitor, err := net.Dial("udp", endpoint.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	if _, err := visitor.Write(make([]byte, configuration.MaxDatagramSize+2)); err != nil {
		t.Fatal(err)
	}
	if _, err := visitor.Write([]byte("datagram")); err != nil {
		t.Fatal(err)
	}
	if err := visitor.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 64)
	length, err := visitor.Read(response)
	if err != nil {
		t.Fatal(err)
	}
	if string(response[:length]) != "datagram" {
		t.Fatalf("response = %q", response[:length])
	}
	endpoint.Close()
	select {
	case err := <-serveErrors:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestForwardClientCancellationInterruptsBlockedFrameWrite(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, peer := net.Pipe()
	defer peer.Close()
	lease, ok := proxyudp.NewLimiter(config.DefaultUDPConfig()).AcquireWithoutSource("client", "forward", time.Now())
	if !ok {
		t.Fatal("lease rejected")
	}
	defer lease.Close()
	queue := proxyudp.NewDatagramQueue(1, lease)
	if !queue.Enqueue([]byte("blocked")) {
		t.Fatal("packet rejected")
	}
	packets := queue.Packets()
	dequeued := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ForwardClient(ctx, stream, packets, func(int) { close(dequeued) },
			func(context.Context, []byte) error { return nil }, 64, time.Minute)
	}()
	select {
	case <-dequeued:
	case <-time.After(time.Second):
		t.Fatal("sender did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancelled sender waited for its write deadline")
	}
}

func TestForwardClientClosedQueueTerminates(t *testing.T) {
	stream, peer := net.Pipe()
	defer peer.Close()
	packets := make(chan proxyudp.QueuedDatagram)
	close(packets)
	done := make(chan error, 1)
	go func() {
		done <- ForwardClient(context.Background(), stream, packets, func(int) {},
			func(context.Context, []byte) error { return nil }, 64, time.Second)
	}()
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("closed queue error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("closed queue kept sending empty datagrams")
	}
}

func TestForwardClientCancellationReachesResponseWriter(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, peer := net.Pipe()
	defer peer.Close()
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- ForwardClient(ctx, stream, make(chan proxyudp.QueuedDatagram), func(int) {},
			func(responseContext context.Context, _ []byte) error {
				close(started)
				<-responseContext.Done()
				return responseContext.Err()
			}, 64, time.Minute)
	}()
	_ = peer.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := peer.Write([]byte("\x00\x00\x00\x05reply")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("response did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("response task did not join")
	}
}

func TestEndpointCloseCancelsAssociationHandler(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.MaxDatagramSize = 64
	configuration.MaxQueuedDatagramsPerAssociation = 4
	endpoint, err := Listen(
		context.Background(), "127.0.0.1:0", "client", "forward", configuration,
		proxyudp.NewLimiter(configuration),
	)
	if err != nil {
		t.Fatal(err)
	}
	handlerStarted := make(chan struct{})
	handlerStopped := make(chan struct{})
	serveErrors := make(chan error, 1)
	go func() {
		serveErrors <- endpoint.Serve(func(association *Association) {
			close(handlerStarted)
			<-association.Context.Done()
			close(handlerStopped)
		})
	}()
	visitor, err := net.Dial("udp", endpoint.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	if _, err := visitor.Write([]byte("start")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handlerStarted:
	case <-time.After(time.Second):
		t.Fatal("association handler did not start")
	}
	if err := endpoint.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	select {
	case <-handlerStopped:
	case <-time.After(time.Second):
		t.Fatal("association handler did not stop")
	}
	select {
	case err := <-serveErrors:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Serve did not stop")
	}
}

func TestEndpointExpiresIdleAssociationAndReleasesCapacity(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	configuration.AssociationIdleTimeout = 20 * time.Millisecond
	configuration.MaxAssociations = 1
	configuration.MaxAssociationsPerClient = 1
	configuration.MaxAssociationsPerProxy = 1
	endpoint, err := Listen(
		context.Background(), "127.0.0.1:0", "client", "forward", configuration,
		proxyudp.NewLimiter(configuration),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer endpoint.Close()
	started := make(chan struct{}, 2)
	go func() {
		_ = endpoint.Serve(func(association *Association) {
			started <- struct{}{}
			<-association.Context.Done()
		})
	}()

	first, err := net.Dial("udp", endpoint.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_, _ = first.Write([]byte("first"))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first association did not start")
	}

	deadline := time.Now().Add(time.Second)
	for endpoint.limiter.SnapshotStats().Associations != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if stats := endpoint.limiter.SnapshotStats(); stats.Associations != 0 {
		t.Fatalf("idle association was not released: %+v", stats)
	}

	second, err := net.Dial("udp", endpoint.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	_, _ = second.Write([]byte("second"))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("released capacity was not reusable")
	}
}

func TestForwardActivityCannotReviveExpiredAssociation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	current := &associationRuntime{cancel: cancel}
	current.touch()
	last := current.lastActivity
	current.closeIfIdle(last.Add(-time.Nanosecond))
	if ctx.Err() != nil {
		t.Fatal("stale sweep cancelled active association")
	}
	current.closeIfIdle(last)
	current.touch()
	if ctx.Err() == nil || !current.lastActivity.Equal(last) {
		t.Fatal("late activity revived an expired association")
	}
}

func TestExpiredForwardAssociationDoesNotCaptureNextPacket(t *testing.T) {
	configuration := config.DefaultUDPConfig()
	limiter := proxyudp.NewLimiter(configuration)
	endpoint, err := Listen(t.Context(), "127.0.0.1:0", "client", "forward", configuration, limiter)
	if err != nil {
		t.Fatal(err)
	}
	visitor, err := net.Dial("udp", endpoint.Addr().String())
	if err != nil {
		endpoint.Close()
		t.Fatal(err)
	}
	defer visitor.Close()
	started := make(chan *Association, 2)
	release := make(chan struct{})
	done := make(chan error, 1)
	defer func() {
		close(release)
		endpoint.Close()
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Errorf("unexpected listener error: %v", err)
		}
		if stats := limiter.SnapshotStats(); stats != (proxyudp.Stats{}) {
			t.Errorf("handoff retained resources: %+v", stats)
		}
	}()
	go func() {
		done <- endpoint.Serve(func(association *Association) {
			started <- association
			<-release
		})
	}()
	send := func(message string) *Association {
		t.Helper()
		if _, err := visitor.Write([]byte(message)); err != nil {
			t.Fatal(err)
		}
		select {
		case current := <-started:
			return current
		case <-time.After(time.Second):
			t.Fatal("packet did not start a new association")
			return nil
		}
	}
	first := send("first")
	// Keep the expired handler alive until the same source has been re-admitted.
	endpoint.mutex.Lock()
	for _, current := range endpoint.associations {
		current.closeIfIdle(time.Now())
	}
	endpoint.mutex.Unlock()
	second := send("second")
	if first == second || first.Context.Err() == nil || second.Context.Err() != nil {
		t.Fatal("unexpected association ownership")
	}
	select {
	case packet := <-second.Packets:
		second.ReleaseQueue(len(packet.Payload()))
		if string(packet.Payload()) != "second" {
			t.Fatalf("unexpected payload %q", packet.Payload())
		}
	case <-time.After(time.Second):
		t.Fatal("replacement did not receive packet")
	}
}

func BenchmarkForwardDatagramQueue(b *testing.B) {
	for _, size := range []int{64, 512, 1400, 8192} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			configuration := config.DefaultUDPConfig()
			lease, ok := proxyudp.NewLimiter(configuration).AcquireWithoutSource("client", "forward", time.Now())
			if !ok {
				b.Fatal("lease rejected")
			}
			defer lease.Close()
			current := &associationRuntime{
				association: Association{Context: b.Context()},
				queue:       proxyudp.NewDatagramQueue(32, lease),
			}
			payload := make([]byte, size)
			b.ReportAllocs()
			for b.Loop() {
				if current.enqueue(payload) != packetAccepted {
					b.Fatal("queue rejected")
				}
				packet := <-current.queue.Packets()
				lease.ReleaseQueue(len(packet.Payload()))
				if err := packet.Write(io.Discard, configuration.MaxDatagramSize); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestForwardSweepStopsAndRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		configuration := config.DefaultUDPConfig()
		configuration.AssociationIdleTimeout = time.Second
		configuration.MaxQueuedDatagramsPerAssociation = 1
		ctx, cancel := context.WithCancel(t.Context())
		endpoint := &Endpoint{
			context: ctx, configuration: configuration,
			limiter: proxyudp.NewLimiter(configuration), associations: make(map[netip.AddrPort]*associationRuntime),
		}
		defer func() {
			cancel()
			endpoint.waitGroup.Wait()
		}()
		address := netip.MustParseAddrPort("192.0.2.1:1234")
		check := func(active bool, count int) {
			t.Helper()
			endpoint.mutex.Lock()
			defer endpoint.mutex.Unlock()
			if endpoint.sweeping != active || len(endpoint.associations) != count {
				t.Fatalf("sweeping=%v, associations=%d", endpoint.sweeping, len(endpoint.associations))
			}
		}
		for range 2 {
			if !endpoint.deliver(address, []byte("test"), func(current *Association) {
				<-current.Context.Done()
			}) {
				t.Fatal("delivery rejected")
			}
			synctest.Wait()
			check(true, 1)
			time.Sleep(2 * time.Second)
			synctest.Wait()
			check(false, 0)
			if endpoint.limiter.SnapshotStats() != (proxyudp.Stats{}) {
				t.Fatal("idle endpoint retained sweep or lease")
			}
		}
	})
}
