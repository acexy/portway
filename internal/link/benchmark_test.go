package link

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/protocol"
)

// Complete the control write inline so the next iteration can reuse its buffer.
func benchmarkRequest(broker *Broker, target Target, handler StreamHandler) (string, error) {
	target.Direction = protocol.LinkDirectionProxy
	offer, err := broker.createPending(target, nil, nil, handler, nil)
	if err != nil {
		return "", err
	}
	return offer.LinkID, broker.sendOpen(offer)
}

func BenchmarkBrokerPendingLifecycle(b *testing.B) {
	ctx, cancelContext := context.WithCancel(context.Background())
	broker := NewBroker(ctx)
	var controlFrames bytes.Buffer
	target := Target{
		ClientID:    "benchmark-client",
		SessionID:   "benchmark-session",
		BindingName: "benchmark-proxy",
		TrafficType: TrafficTypeTCP,
		BindingID:   "benchmark-binding",
		Writer:      control.NewWriter(&controlFrames),
	}
	b.Cleanup(func() {
		cancelContext()
		broker.Close()
	})

	b.ReportAllocs()
	for b.Loop() {
		controlFrames.Reset()
		linkID, err := benchmarkRequest(broker, target, func(context.Context, string, net.Conn) error {
			return nil
		})
		if err != nil {
			b.Fatal(err)
		}
		broker.cancel(linkID, false, context.Canceled)
	}
}

func BenchmarkBrokerPendingLifecycleParallel(b *testing.B) {
	ctx, cancelContext := context.WithCancel(context.Background())
	broker := NewBroker(ctx)
	target := Target{
		ClientID:    "benchmark-client",
		SessionID:   "benchmark-session",
		BindingName: "benchmark-proxy",
		TrafficType: TrafficTypeTCP,
		BindingID:   "benchmark-binding",
		Writer:      control.NewWriter(io.Discard),
	}
	b.Cleanup(func() {
		cancelContext()
		broker.Close()
	})

	b.ReportAllocs()
	b.RunParallel(func(parallel *testing.PB) {
		for parallel.Next() {
			linkID, err := benchmarkRequest(broker, target, func(context.Context, string, net.Conn) error {
				return nil
			})
			if err != nil {
				b.Fatal(err)
			}
			broker.cancel(linkID, false, context.Canceled)
		}
	})
}

func BenchmarkBrokerBindLifecycle(b *testing.B) {
	ctx, cancelContext := context.WithCancel(context.Background())
	broker := NewBroker(ctx)
	var controlFrames bytes.Buffer
	target := Target{
		ClientID:    "benchmark-client",
		SessionID:   "benchmark-session",
		BindingName: "benchmark-proxy",
		TrafficType: TrafficTypeTCP,
		BindingID:   "benchmark-binding",
		Writer:      control.NewWriter(&controlFrames),
	}
	b.Cleanup(func() {
		cancelContext()
		broker.Close()
	})

	bindResults := make(chan error, 1)
	handlerReady := make(chan struct{})
	releaseHandler := make(chan struct{})
	b.ReportAllocs()
	for b.Loop() {
		controlFrames.Reset()
		linkID, err := benchmarkRequest(broker, target, func(context.Context, string, net.Conn) error {
			handlerReady <- struct{}{}
			<-releaseHandler
			return nil
		})
		if err != nil {
			b.Fatal(err)
		}
		envelope, err := protocol.ReadControl(&controlFrames)
		if err != nil {
			b.Fatal(err)
		}
		var openLink protocol.OpenLink
		if err := protocol.DecodePayload(envelope, &openLink); err != nil {
			b.Fatal(err)
		}
		if openLink.LinkID != linkID {
			b.Fatal("open link identifier mismatch")
		}

		serverData, clientData := net.Pipe()
		go func() {
			bindResults <- broker.Bind(context.Background(), serverData, protocol.BindLink{
				Direction: protocol.LinkDirectionProxy,
				ClientID:  target.ClientID,
				SessionID: target.SessionID,
				ProxyType: protocol.ProxyType(target.TrafficType),
				BindingID: target.BindingID,
				LinkID:    openLink.LinkID,
				Ticket:    openLink.Ticket,
			}, authentication.Context{})
		}()
		bindEnvelope, err := protocol.ReadControl(clientData)
		if err != nil {
			clientData.Close()
			b.Fatal(err)
		}
		var bindResult protocol.BindResult
		if err := protocol.DecodePayload(bindEnvelope, &bindResult); err != nil {
			clientData.Close()
			b.Fatal(err)
		}
		if bindResult.Status != protocol.LinkStatusAccepted {
			clientData.Close()
			b.Fatalf("binding rejected: %+v", bindResult)
		}
		<-handlerReady
		releaseHandler <- struct{}{}
		if err := <-bindResults; err != nil {
			clientData.Close()
			b.Fatal(err)
		}
		clientData.Close()
	}
}

func BenchmarkBrokerSaturated(b *testing.B) {
	for _, state := range []string{"Pending", "Active"} {
		b.Run(state, func(b *testing.B) {
			broker := NewBroker(b.Context())
			defer broker.Close()
			target := Target{ClientID: "client", BindingName: "proxy", MaxActiveLinks: 1}
			broker.SetIdleReclaimer(func(string, func() bool) {})
			// Keep quota occupied without the expiration timer skewing long runs.
			broker.mutex.Lock()
			if state == "Pending" {
				broker.incrementPendingLocked(target)
			} else {
				broker.incrementActiveLocked(target)
			}
			broker.mutex.Unlock()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := broker.OfferStream(target, nil); err != ErrCapacityReached {
					b.Fatalf("unexpected admission result: %v", err)
				}
			}
		})
	}
}
