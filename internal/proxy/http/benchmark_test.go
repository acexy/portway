package http

import (
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/acexy/portway/internal/config"
)

func BenchmarkHTTPProxy(b *testing.B) {
	binding, cleanup := newTestBinding(b, config.DefaultServer().Proxies.HTTP.HTTPConfig)
	b.Cleanup(cleanup)
	binding.proxy.Transport = roundTripFunc(func(request *stdhttp.Request) (*stdhttp.Response, error) {
		return &stdhttp.Response{
			StatusCode:    stdhttp.StatusOK,
			Header:        make(stdhttp.Header),
			Body:          io.NopCloser(strings.NewReader("portway")),
			ContentLength: 7,
			Request:       request,
		}, nil
	})

	b.ReportAllocs()
	for b.Loop() {
		request := httptest.NewRequest(stdhttp.MethodGet, "http://app.example.com/resource?q=1", nil)
		request.Header.Set("X-Forwarded-For", "untrusted")
		response := httptest.NewRecorder()
		binding.ServeHTTP(response, request)
		if response.Code != stdhttp.StatusOK {
			b.Fatalf("unexpected status %d", response.Code)
		}
	}
}
