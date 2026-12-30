package link

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

type deliveryFailureConnection struct {
	net.Conn
	writeError    error
	deadlineError error
	closed        atomic.Bool
}

func (connection *deliveryFailureConnection) Write(payload []byte) (int, error) {
	if connection.writeError != nil {
		return 0, connection.writeError
	}
	return len(payload), nil
}

func (connection *deliveryFailureConnection) SetDeadline(time.Time) error {
	return connection.deadlineError
}

func (connection *deliveryFailureConnection) Close() error {
	connection.closed.Store(true)
	return nil
}

func TestBindFailureNotifiesOwnerAfterPromotion(t *testing.T) {
	for _, stage := range []string{"response", "deadline"} {
		t.Run(stage, func(t *testing.T) {
			broker := NewBroker(context.Background())
			defer broker.Close()
			target := Target{
				Direction: protocol.LinkDirectionProxy,
				ClientID:  "client", SessionID: "session", BindingID: "binding",
				BindingName: "proxy", TrafficType: TrafficTypeTCP,
			}
			ready := make(chan linkOpenResult, 1)
			cancelled := 0
			offer, err := broker.createPending(target, func(string) { cancelled++ }, ready,
				func(context.Context, string, net.Conn) error {
					t.Fatal("failed stream was delivered to handler")
					return nil
				}, nil)
			if err != nil {
				t.Fatal(err)
			}
			connection := &deliveryFailureConnection{}
			if stage == "response" {
				connection.writeError = io.ErrClosedPipe
			} else {
				connection.deadlineError = io.ErrClosedPipe
			}
			err = broker.Bind(context.Background(), connection, protocol.BindLink{
				Direction: protocol.LinkDirectionProxy,
				ClientID:  target.ClientID, SessionID: target.SessionID,
				ProxyType: protocol.ProxyTypeTCP, BindingID: target.BindingID,
				LinkID: offer.LinkID, Ticket: offer.Ticket,
			}, authentication.Context{})
			if !errors.Is(err, io.ErrClosedPipe) || !connection.closed.Load() {
				t.Fatalf("bind error = %v, closed = %v", err, connection.closed.Load())
			}
			broker.cancelAny(offer.LinkID, context.Canceled)
			broker.Close()
			if cancelled != 1 {
				t.Fatalf("owner notified %d times", cancelled)
			}
			select {
			case result := <-ready:
				if !errors.Is(result.err, io.ErrClosedPipe) || result.connection != nil {
					t.Fatalf("unexpected delivery: %+v", result)
				}
			default:
				t.Fatal("stream waiter was not notified")
			}
			if stats := broker.SnapshotStats(); stats.Pending != 0 || stats.Active != 0 {
				t.Fatalf("retained links: %+v", stats)
			}
			if len(broker.pendingClients)+len(broker.activeClients) != 0 {
				t.Fatal("capacity counters were retained")
			}
		})
	}
}

type blockedControlWriter struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (writer *blockedControlWriter) Write([]byte) (int, error) {
	writer.once.Do(func() { close(writer.started) })
	<-writer.release
	return 0, io.ErrClosedPipe
}

func TestOpenStreamCancellationDoesNotWaitForControlWrite(t *testing.T) {
	broker := NewBroker(t.Context())
	defer broker.Close()
	writer := &blockedControlWriter{started: make(chan struct{}), release: make(chan struct{})}
	defer close(writer.release)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := broker.OpenStream(ctx, Target{TrafficType: TrafficTypeHTTP, Writer: control.NewWriter(writer)})
		result <- err
	}()
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("open was never written")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || broker.SnapshotStats() != (Stats{}) {
			t.Fatalf("cancellation left a link: %v %+v", err, broker.SnapshotStats())
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled HTTP dial waited for control write")
	}
}

func TestAsyncStreamSendRetainsCapacityUntilWriterExits(t *testing.T) {
	broker := NewBroker(context.Background())
	broker.sendSlots = make(chan struct{}, 1)
	writer := &blockedControlWriter{started: make(chan struct{}), release: make(chan struct{})}
	defer broker.Close()
	defer close(writer.release)
	target := Target{ClientID: "client", BindingName: "proxy", Writer: control.NewWriter(writer)}
	cancelled := make(chan struct{}, 1)
	linkID, err := broker.ServeStreamAsync(target, func(string) { cancelled <- struct{}{} }, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-writer.started:
	case <-time.After(time.Second):
		t.Fatal("control writer did not start")
	}
	// Releasing the Pending reservation must not admit another blocked sender.
	failure := protocol.LinkFailed{LinkID: linkID, Code: protocol.LinkErrorTransportFailed}
	broker.ReportFailure(target.ClientID, "", protocol.LinkDirectionForward, failure)
	if broker.SnapshotStats().Pending != 1 {
		t.Fatal("Forward failure cancelled a Proxy link")
	}
	broker.ReportFailure(target.ClientID, "", protocol.LinkDirectionProxy, failure)
	if _, err := broker.ServeStreamAsync(target, nil, nil); !errors.Is(err, ErrCapacityReached) {
		t.Fatalf("send capacity was released prematurely: %v", err)
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("pending owner was not cancelled")
	}
}

func TestAsyncStreamWriteFailureClosesVisitor(t *testing.T) {
	broker := NewBroker(context.Background())
	defer broker.Close()
	connection, peer := net.Pipe()
	peer.Close()
	defer connection.Close()
	cancelled := make(chan struct{}, 1)
	_, err := broker.ServeStreamAsync(Target{Writer: control.NewWriter(connection)},
		func(string) { cancelled <- struct{}{} }, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("failed send retained the visitor")
	}
	broker.Close()
	if len(broker.sendSlots) != 0 || broker.SnapshotStats().Pending != 0 {
		t.Fatal("failed send retained capacity")
	}
}
func TestCancellationDuringOpenUsesSameSendSlot(t *testing.T) {
	broker := NewBroker(t.Context())
	broker.sendSlots = make(chan struct{}, 1)
	defer broker.Close()
	server, peer := net.Pipe()
	defer server.Close()
	defer peer.Close()
	if err := peer.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	target := Target{BindingID: "binding", Writer: control.NewWriter(server), TrafficType: TrafficTypeTCP}
	if _, err := broker.ServeStreamAsync(target, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Consume only the first byte so the open writer still holds the sole slot.
	var first [1]byte
	if _, err := io.ReadFull(peer, first[:]); err != nil {
		t.Fatal(err)
	}
	broker.CancelBinding(target.BindingID)
	reader := io.MultiReader(bytes.NewReader(first[:]), peer)
	for _, kind := range []protocol.MessageType{protocol.MessageOpenLink, protocol.MessageCancelLink} {
		envelope, err := protocol.ReadControl(reader)
		if err != nil || envelope.Type != kind {
			t.Fatalf("expected %s, got %s, %v", kind, envelope.Type, err)
		}
	}
}

func TestRevokedTicketCannotStartOpen(t *testing.T) {
	broker := NewBroker(t.Context())
	defer broker.Close()
	var output bytes.Buffer
	offer, err := broker.createPending(Target{Writer: control.NewWriter(&output), Direction: protocol.LinkDirectionProxy}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	broker.cancel(offer.LinkID, false, context.Canceled)
	if err := broker.sendOpen(offer); !errors.Is(err, context.Canceled) || output.Len() != 0 {
		t.Fatalf("revoked open wrote %d bytes, err=%v", output.Len(), err)
	}
}
