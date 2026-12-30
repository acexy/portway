package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/protocol"
	"github.com/acexy/portway/internal/security/ipfilter"
)

// newPublicHTTPServer supplies the common public HTTP limits and request context.
// The caller configures protocols and TLS explicitly before starting Serve.
func newPublicHTTPServer(ctx context.Context, configuration config.HTTPConfig, handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: configuration.Timeouts.ReadHeaderTimeout,
		IdleTimeout:       configuration.Timeouts.PublicIdleTimeout,
		MaxHeaderBytes:    configuration.Limits.MaxHeaderBytes,
		ConnContext:       ipfilter.HTTPConnectionContext,
		BaseContext:       httpBaseContext(ctx),
	}
}

// serveHTTP runs in the process-owned WaitGroup. Listener failure stops
// the transport accept loop after making the original failure available to Run.
func (s *Service) serveHTTP(server *http.Server, listener net.Listener, listenerErrors chan<- error) {
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		listenerErrors <- err
		s.transportServer.Close()
	}
}

type httpShutdown struct {
	server  *http.Server
	timeout time.Duration
}

// Start all drains together so slow handlers cannot extend another listener's budget.
func (s *Service) shutdownHTTP(servers []httpShutdown) {
	start := time.Now()
	var drains sync.WaitGroup
	for _, target := range servers {
		drains.Go(func() {
			ctx, cancel := context.WithDeadline(context.Background(), start.Add(target.timeout))
			defer cancel()
			if err := target.server.Shutdown(ctx); err != nil {
				s.logger.Warn("forcing HTTP server shutdown", errors.Join(err, target.server.Close()))
			}
		})
	}
	drains.Wait()
}

func (s *Service) listenPublicHTTP(
	ctx context.Context, configuration config.ServerConfig, sourceFilter *ipfilter.Filter,
	admission *httpAdmission, scheme protocol.HTTPPublicScheme,
) (*http.Server, net.Listener, error) {
	secure := scheme == protocol.HTTPPublicSchemeHTTPS
	address := configuration.Proxies.HTTP.Listeners.HTTP.ListenAddress
	if secure {
		address = configuration.Proxies.HTTP.Listeners.HTTPS.ListenAddress
	}
	if address == "" {
		return nil, nil, nil
	}
	var tlsConfig *tls.Config
	if secure {
		certificates, err := newHTTPSCertificateManager(s.logger.WithComponent("https_certificate"), configuration.Proxies.HTTP.Listeners.HTTPS)
		if err != nil {
			return nil, nil, fmt.Errorf("initialize HTTPS certificate: %w", err)
		}
		s.httpsCertificates = certificates
		tlsConfig = &tls.Config{
			MinVersion: tls.VersionTLS12, GetCertificate: certificates.getCertificate,
			NextProtos: []string{"h2", "http/1.1"},
		}
	}
	name := string(scheme)
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
	if err != nil {
		return nil, nil, fmt.Errorf("listen for %s proxy requests on %q: %w", strings.ToUpper(name), address, err)
	}
	header := configuration.Security.HTTPSourceIPHeader
	if header == "" {
		listener = ipfilter.WrapListenerFor(listener, sourceFilter, name+"_socket")
	}
	handler := ipfilter.HTTPHandler(sourceFilter, header, s.proxyRegistry, name+"_header")
	server := newPublicHTTPServer(ctx, configuration.Proxies.HTTP.HTTPConfig, handler)
	server.Protocols = new(http.Protocols)
	server.Protocols.SetHTTP1(true)
	server.Protocols.SetHTTP2(secure)
	server.Protocols.SetUnencryptedHTTP2(!secure)
	server.TLSConfig = tlsConfig
	s.logger.WithComponent("proxy_http").InfoWithFields("public "+strings.ToUpper(name)+" listener started", map[string]any{
		"event": name + "_listener_started", "listen_address": address,
	})
	return server, admission.wrap(listener, tlsConfig), nil
}
