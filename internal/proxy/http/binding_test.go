package http

import (
	"bufio"
	"context"
	"io"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/acexy/portway/internal/config"
	"github.com/acexy/portway/internal/link"
	"github.com/acexy/portway/internal/logging"
	"github.com/acexy/portway/internal/security/ipfilter"
)

type timeoutRoundTripper func(*stdhttp.Request) (*stdhttp.Response, error)

func (roundTripper timeoutRoundTripper) RoundTrip(
	request *stdhttp.Request,
) (*stdhttp.Response, error) {
	return roundTripper(request)
}

type upstreamTimeoutError struct{}

func (upstreamTimeoutError) Error() string   { return "upstream response header timeout" }
func (upstreamTimeoutError) Timeout() bool   { return true }
func (upstreamTimeoutError) Temporary() bool { return true }

var _ net.Error = upstreamTimeoutError{}

type blockingRequestBody struct {
	closed chan struct{}
	once   sync.Once
}

func (body *blockingRequestBody) Read([]byte) (int, error) {
	<-body.closed
	return 0, stdhttp.ErrBodyReadAfterClose
}

func (body *blockingRequestBody) Close() error {
	body.once.Do(func() { close(body.closed) })
	return nil
}

func TestReverseProxyReturnsGatewayTimeoutForUpstreamTimeout(t *testing.T) {
	binding, cleanup := newTestBinding(t, config.DefaultServer().Proxies.HTTP.HTTPConfig)
	defer cleanup()
	binding.proxy.Transport = timeoutRoundTripper(
		func(*stdhttp.Request) (*stdhttp.Response, error) {
			return nil, upstreamTimeoutError{}
		},
	)
	request := httptest.NewRequest(
		stdhttp.MethodGet,
		"http://app.example.com/resource",
		nil,
	)
	response := httptest.NewRecorder()
	result := binding.ServeHTTPResult(binding.requests, response, request)
	if response.Code != stdhttp.StatusGatewayTimeout {
		t.Fatalf("response status = %d, want %d", response.Code, stdhttp.StatusGatewayTimeout)
	}
	if result.StatusCode != stdhttp.StatusGatewayTimeout ||
		result.ErrorCode != "upstream_timeout" || result.Err == nil {
		t.Fatalf("request result = %+v, want upstream timeout", result)
	}
}

func TestNoBodyDoesNotLimitSlowResponse(t *testing.T) {
	configuration := config.DefaultServer().Proxies.HTTP.HTTPConfig
	configuration.RequestBodyTimeout = 10 * time.Millisecond
	binding, cleanup := newTestBinding(t, configuration)
	defer cleanup()
	binding.proxy.Transport = timeoutRoundTripper(func(request *stdhttp.Request) (*stdhttp.Response, error) {
		select {
		case <-request.Context().Done():
			return nil, request.Context().Err()
		case <-time.After(3 * configuration.RequestBodyTimeout):
		}
		return &stdhttp.Response{
			StatusCode: stdhttp.StatusOK, Header: make(stdhttp.Header),
			Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2,
		}, nil
	})
	response := httptest.NewRecorder()
	request := httptest.NewRequest(stdhttp.MethodGet, "http://app.example.com/", nil)
	binding.ServeHTTP(response, request)
	if response.Code != stdhttp.StatusOK || response.Body.String() != "ok" {
		t.Fatalf("empty request interrupted slow response: %d %q", response.Code, response.Body.String())
	}
}

func TestReverseProxyReturnsServiceUnavailableForBackendCapacity(t *testing.T) {
	binding, cleanup := newTestBinding(t, config.DefaultServer().Proxies.HTTP.HTTPConfig)
	defer cleanup()
	for _, capacityError := range []error{errConnectionCapacity, link.ErrCapacityReached} {
		binding.proxy.Transport = timeoutRoundTripper(func(*stdhttp.Request) (*stdhttp.Response, error) {
			return nil, capacityError
		})
		response := httptest.NewRecorder()
		result := binding.ServeHTTPResult(binding.requests, response,
			httptest.NewRequest(stdhttp.MethodGet, "http://app.example.com/", nil))
		if response.Code != stdhttp.StatusServiceUnavailable || result.ErrorCode != "capacity_exceeded" {
			t.Fatalf("unexpected capacity response: %+v", result)
		}
	}
}

func TestReverseProxyRejectsOversizedRequestBody(t *testing.T) {
	configuration := config.DefaultServer().Proxies.HTTP.HTTPConfig
	configuration.MaxRequestBodyBytes = 4
	binding, cleanup := newTestBinding(t, configuration)
	defer cleanup()
	binding.proxy.Transport = timeoutRoundTripper(func(request *stdhttp.Request) (*stdhttp.Response, error) {
		_, err := io.ReadAll(request.Body)
		return nil, err
	})
	request := httptest.NewRequest(stdhttp.MethodPost, "http://app.example.com/", strings.NewReader("12345"))
	request.ContentLength = -1
	response := httptest.NewRecorder()

	result := binding.ServeHTTPResult(binding.requests, response, request)

	if response.Code != stdhttp.StatusRequestEntityTooLarge {
		t.Fatalf("response status = %d, want %d", response.Code, stdhttp.StatusRequestEntityTooLarge)
	}
	if result.StatusCode != stdhttp.StatusRequestEntityTooLarge ||
		result.ErrorCode != "request_body_too_large" || result.Err == nil {
		t.Fatalf("request result = %+v, want body limit failure", result)
	}
}

func TestNormalizeRequestHost(t *testing.T) {
	for _, host := range []string{"app.example.com", "APP.EXAMPLE.COM.:443", "app.example.com:65535"} {
		if got, err := NormalizeRequestHost(host); err != nil || got != "app.example.com" {
			t.Fatalf("host %q normalized to %q: %v", host, got, err)
		}
	}
	for _, host := range []string{"app.example.com:", "app.example.com:0", "app.example.com:65536",
		"app.example.com:http", "[app.example.com]:443", "app.example.com:80:80", "K.example.com"} {
		if _, err := NormalizeRequestHost(host); err == nil {
			t.Fatalf("invalid host %q accepted", host)
		}
	}
}

func TestStalledUploadReturnsHTTPError(t *testing.T) {
	for _, test := range []struct {
		name    string
		timeout time.Duration
		maxSize int64
		status  int
	}{
		{"timeout", 50 * time.Millisecond, 0, stdhttp.StatusRequestTimeout},
		{"known_oversize", 0, 4, stdhttp.StatusRequestEntityTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuration := config.DefaultServer().Proxies.HTTP.HTTPConfig
			configuration.RequestBodyTimeout = test.timeout
			configuration.MaxRequestBodyBytes = test.maxSize
			binding, cleanup := newTestBinding(t, configuration)
			defer cleanup()
			binding.proxy.Transport = timeoutRoundTripper(func(request *stdhttp.Request) (*stdhttp.Response, error) {
				if test.maxSize > 0 {
					t.Error("oversized request reached upstream")
				}
				_, err := io.Copy(io.Discard, request.Body)
				return nil, err
			})
			server := httptest.NewServer(binding)
			defer server.Close()
			connection := startStalledUpload(t, server)
			defer connection.Close()
			response, err := stdhttp.ReadResponse(bufio.NewReader(connection), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != test.status {
				t.Fatalf("stalled upload returned %d, want %d", response.StatusCode, test.status)
			}
		})
	}
}

func TestReverseProxyTimesOutRequestBody(t *testing.T) {
	configuration := config.DefaultServer().Proxies.HTTP.HTTPConfig
	configuration.RequestBodyTimeout = 20 * time.Millisecond
	binding, cleanup := newTestBinding(t, configuration)
	defer cleanup()
	binding.proxy.Transport = timeoutRoundTripper(func(request *stdhttp.Request) (*stdhttp.Response, error) {
		_, err := io.ReadAll(request.Body)
		return nil, err
	})
	body := &blockingRequestBody{closed: make(chan struct{})}
	request := httptest.NewRequest(stdhttp.MethodPost, "http://app.example.com/", body)
	response := httptest.NewRecorder()

	result := binding.ServeHTTPResult(binding.requests, response, request)

	if response.Code != stdhttp.StatusRequestTimeout {
		t.Fatalf("response status = %d, want %d", response.Code, stdhttp.StatusRequestTimeout)
	}
	if result.StatusCode != stdhttp.StatusRequestTimeout ||
		result.ErrorCode != "request_body_timeout" || result.Err == nil {
		t.Fatalf("request result = %+v, want request body timeout", result)
	}
}

func newTestBinding(t *testing.T, configuration config.HTTPConfig) (*Binding, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	broker := link.NewBroker(ctx)
	binding := NewBinding(
		ctx, configuration, "client", "binding-one", "app.example.com", broker,
		NewConnectionLimiter(1), nil,
	)
	return binding, func() {
		binding.Close()
		cancel()
		broker.Close()
	}
}

func TestReverseProxyForwardsValidatedClientIPChain(t *testing.T) {
	binding, cleanup := newTestBinding(t, config.DefaultServer().Proxies.HTTP.HTTPConfig)
	defer cleanup()
	var forwarded stdhttp.Header
	binding.proxy.Transport = timeoutRoundTripper(
		func(request *stdhttp.Request) (*stdhttp.Response, error) {
			forwarded = request.Header.Clone()
			return &stdhttp.Response{
				StatusCode: stdhttp.StatusNoContent,
				Header:     make(stdhttp.Header),
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		},
	)
	rulesPath := filepath.Join(t.TempDir(), "deny.txt")
	if err := os.WriteFile(rulesPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	filter, err := ipfilter.New(t.Context(), logging.New("http-forward-test"), rulesPath)
	if err != nil {
		t.Fatal(err)
	}
	defer filter.Close()
	handler := ipfilter.HTTPHandler(filter, "X-Real-IP", binding)

	serverConnection, clientConnection := net.Pipe()
	defer serverConnection.Close()
	defer clientConnection.Close()
	request := httptest.NewRequest(
		stdhttp.MethodGet,
		"http://app.example.com/resource",
		nil,
	)
	request.Header.Set("X-Real-IP", "198.51.100.10, 203.0.113.20")
	request.Header.Set("Forwarded", "for=192.0.2.99")
	request.Header.Set("X-Forwarded-For", "192.0.2.99")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "other.example.com")
	request.Header.Set("X-Forwarded-Prefix", "/public")
	request = request.WithContext(
		ipfilter.HTTPConnectionContext(request.Context(), serverConnection),
	)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != stdhttp.StatusNoContent {
		t.Fatalf("response status = %d, want %d", response.Code, stdhttp.StatusNoContent)
	}
	if forwarded.Get("Forwarded") != "" || forwarded.Get("X-Forwarded-For") != "198.51.100.10, 203.0.113.20" ||
		forwarded.Get("X-Forwarded-Host") != "app.example.com" || forwarded.Get("X-Forwarded-Proto") != "http" ||
		forwarded.Get("X-Forwarded-Prefix") != "/public" {
		t.Fatalf("unexpected forwarding headers: %v", forwarded)
	}
}

func TestSharedResponseBufferOwnershipAndIdleLimit(t *testing.T) {
	limiter := NewConnectionLimiter(2 * maxIdleResponseBuffers)
	pool := limiter.responseBuffers
	borrowed := make([][]byte, maxIdleResponseBuffers+1)
	for i := range borrowed {
		borrowed[i] = pool.Get()
		borrowed[i][0] = byte(i + 1)
	}
	for i, buffer := range borrowed {
		if buffer[0] != byte(i+1) || len(buffer) != responseBufferSize {
			t.Fatal("responses did not receive independent full-size buffers")
		}
		pool.Put(buffer)
	}
	if len(pool) != maxIdleResponseBuffers {
		t.Fatal("idle buffer count exceeded its limit")
	}
	reused := pool.Get()
	if &reused[0] != &borrowed[0][0] || reused[0] != 0 {
		t.Fatal("returned buffer was not cleared and reused")
	}
}
