package http

import (
	"bufio"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/acexy/portway/internal/authentication"
	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/control"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/protocol"
)

func TestClientQuotaReclaimsIdleLinkAcrossDomains(t *testing.T) {
	broker := link.NewBroker(t.Context())
	defer broker.Close()
	limiter := NewConnectionLimiter(8)
	broker.SetIdleReclaimer(limiter.ReclaimIdle)
	controlStream, peer := net.Pipe()
	defer controlStream.Close()
	defer peer.Close()
	writer := control.NewWriter(controlStream)
	deadline := time.Now().Add(5 * time.Second)
	_ = peer.SetDeadline(deadline)
	for _, domain := range []string{"first.example.com", "second.example.com", "third.example.com"} {
		target := link.Target{
			ClientID: "client", SessionID: "session", BindingName: domain, BindingID: domain,
			TrafficType: link.TrafficTypeHTTP, MaxActiveLinks: 1, Writer: writer,
		}
		binding := NewBinding(t.Context(), config.DefaultServer().Proxies.HTTP.HTTPConfig, "client",
			domain, domain, broker, limiter, func() (link.Target, error) { return target, nil })
		defer binding.Close()
		response := httptest.NewRecorder()
		request := httptest.NewRequest(stdhttp.MethodGet, "http://"+domain+"/", nil)
		done := make(chan struct{})
		go func() {
			defer close(done)
			binding.ServeHTTP(response, request)
		}()
		envelope, err := protocol.ReadControl(peer)
		if err != nil {
			t.Fatal(err)
		}
		var offer protocol.OpenLink
		if err := protocol.DecodePayload(envelope, &offer); err != nil {
			t.Fatal(err)
		}
		server, client := net.Pipe()
		defer client.Close()
		_ = client.SetDeadline(deadline)
		go func() {
			_ = broker.Bind(t.Context(), server, protocol.BindLink{
				Direction: protocol.LinkDirectionProxy,
				ClientID:  "client", SessionID: "session", ProxyType: protocol.ProxyTypeHTTP,
				BindingID: domain, LinkID: offer.LinkID, Ticket: offer.Ticket,
			}, authentication.Context{})
		}()
		if _, err := protocol.ReadControl(client); err != nil {
			t.Fatal(err)
		}
		upstream, err := stdhttp.ReadRequest(bufio.NewReader(client))
		if err != nil {
			t.Fatal(err)
		}
		upstream.Body.Close()
		if _, err := io.WriteString(client, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("response stalled")
		}
		if response.Code != 200 || response.Body.String() != "ok" || broker.SnapshotStats().Active != 1 || len(limiter.slots) != 1 {
			t.Fatalf("domain %s: status %d, links %+v, slots %d", domain, response.Code, broker.SnapshotStats(), len(limiter.slots))
		}
	}
}
