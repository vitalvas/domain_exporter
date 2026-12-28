package exporter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.vitalvas.com/domain_exporter/internal/lookup"

	"github.com/stretchr/testify/assert"
)

func TestHandler(t *testing.T) {
	t.Run("probe without target returns 400", func(t *testing.T) {
		h := Handler(nil, time.Second, time.Hour, "1.2.3")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/probe?", nil))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("metrics route absent when no domains configured", func(t *testing.T) {
		h := Handler(nil, time.Second, time.Hour, "1.2.3")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("mcp endpoint is served", func(t *testing.T) {
		h := Handler(nil, time.Second, time.Hour, "1.2.3")
		rec := httptest.NewRecorder()
		body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
		req := httptest.NewRequest(http.MethodPost, "/mcp", body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		h.ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), "domain_list")
	})
}

func TestProbeRejectsInvalidTarget(t *testing.T) {
	h := Handler(nil, time.Second, time.Hour, "1.2.3")
	for _, target := range []string{"https://example.com", "example.com\r\nother.com", "example.com?x=y", "127.0.0.1"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/probe?target=%s", url.QueryEscape(target)), nil))
		assert.Equal(t, http.StatusBadRequest, w.Code)
	}
	for _, query := range []string{"target=example.com&target=other.com", "target=example.com&broken=%zz", "target=example.com;other.com"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/probe?%s", query), nil))
		assert.Equal(t, http.StatusBadRequest, w.Code)
	}
}

func TestServeMetrics(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	serveMetrics(w, r, []string{"example.com"}, time.Second, func(context.Context, string) (*lookup.Result, error) {
		return &lookup.Result{Source: lookup.SourceRDAP, Registered: true}, nil
	})

	assert.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Header().Get("Content-Type"), "text/plain")
	assert.Contains(t, w.Body.String(), "# TYPE domain_registered gauge\n")
	assert.Contains(t, w.Body.String(), "domain_registered{domain=\"example.com\"} 1\n")
}

func TestMetricsPropagateRequestCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil).WithContext(ctx)
	serveMetrics(httptest.NewRecorder(), r, []string{"example.com"}, time.Hour, func(ctx context.Context, _ string) (*lookup.Result, error) {
		assert.ErrorIs(t, ctx.Err(), context.Canceled)
		return nil, ctx.Err()
	})
}
