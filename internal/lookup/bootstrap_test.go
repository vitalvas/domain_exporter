package lookup

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const servicesBody = `{"version":"1.0","services":[
  [["com","NET"],["http://plain.example/","https://rdap.example/v1/"]],
  [["kg"],["http://rdap.kg.example/"]],
  [["co.uk"],["https://second-level.example/"]],
  [["uk"],["https://uk.example/"]]
]}`

func serveBootstrap(t *testing.T, handler http.HandlerFunc) *bootstrap {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return newBootstrap(srv.URL, parseRegistries)
}

func TestBootstrapBaseURL(t *testing.T) {
	b := serveBootstrap(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(servicesBody))
	})

	for domain, want := range map[string]string{
		"example.com":     "https://rdap.example/v1/",
		"example.net":     "https://rdap.example/v1/",
		"sub.example.com": "https://rdap.example/v1/",
		"example.kg":      "http://rdap.kg.example/",
		"example.co.uk":   "https://second-level.example/",
		"example.uk":      "https://uk.example/",
	} {
		t.Run(domain, func(t *testing.T) {
			got, err := b.baseURL(t.Context(), domain)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}

	t.Run("TLD without a service", func(t *testing.T) {
		_, err := b.baseURL(t.Context(), "example.io")
		assert.EqualError(t, err, `rdap: no service for "example.io"`)
	})
}

func TestBootstrapFetch(t *testing.T) {
	t.Run("concurrent lookups fetch the list once", func(t *testing.T) {
		var calls atomic.Int32
		b := serveBootstrap(t, func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			_, _ = w.Write([]byte(servicesBody))
		})

		var wg sync.WaitGroup
		for range 20 {
			wg.Go(func() {
				_, err := b.baseURL(t.Context(), "example.com")
				assert.NoError(t, err)
			})
		}
		wg.Wait()
		assert.Equal(t, int32(1), calls.Load())
	})

	t.Run("failed refresh keeps the previous list", func(t *testing.T) {
		var calls atomic.Int32
		b := serveBootstrap(t, func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) > 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(servicesBody))
		})

		_, err := b.baseURL(t.Context(), "example.com")
		require.NoError(t, err)

		b.lists.Delete(currentList)
		for range 2 {
			got, err := b.baseURL(t.Context(), "example.com")
			require.NoError(t, err)
			assert.Equal(t, "https://rdap.example/v1/", got)
		}
		assert.Equal(t, int32(2), calls.Load(), "a failed refresh is not retried on every lookup")
	})

	t.Run("failed first fetch is retried", func(t *testing.T) {
		var calls atomic.Int32
		b := serveBootstrap(t, func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(servicesBody))
		})

		_, err := b.baseURL(t.Context(), "example.com")
		require.ErrorContains(t, err, "unexpected status 500")
		_, err = b.baseURL(t.Context(), "example.com")
		require.NoError(t, err)
	})

	for _, body := range []string{"", "{}", `{"services":[]}`, `{"services":[[["com"]]]}`, `{"services":[[["com"],[]]]}`} {
		t.Run(fmt.Sprintf("rejects %q", body), func(t *testing.T) {
			b := serveBootstrap(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body))
			})
			_, err := b.baseURL(t.Context(), "example.com")
			require.ErrorContains(t, err, "rdap: bootstrap")
		})
	}
}
