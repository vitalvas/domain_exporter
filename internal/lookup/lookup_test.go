package lookup

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRDAP serves both the bootstrap list, which covers only .com, and the
// registry's domain endpoint.
func fakeRDAP(t *testing.T, domainHandler http.HandlerFunc) {
	t.Helper()

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	mux.HandleFunc("/dns.json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"services":[[["com"],["%s/v1/"]]]}`, srv.URL)
	})
	mux.HandleFunc("/v1/domain/", domainHandler)

	orig := rdapBootstrap
	rdapBootstrap = newBootstrap(fmt.Sprintf("%s/dns.json", srv.URL), parseRegistries)
	t.Cleanup(func() {
		rdapBootstrap = orig
		srv.Close()
	})
}

func TestLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	t.Run("queries the registry RDAP server", func(t *testing.T) {
		var path string
		fakeRDAP(t, func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			_, _ = w.Write([]byte(rdapBody))
		})

		res, err := Lookup(ctx, "example.com")
		require.NoError(t, err)
		assert.Equal(t, SourceRDAP, res.Source)
		assert.Equal(t, "/v1/domain/example.com", path)
	})

	t.Run("falls back to WHOIS when RDAP errors", func(t *testing.T) {
		fakeRDAP(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		fakeWhois(t, map[string]string{
			"example.com": withReferral("127.0.0.1", verisignResponse),
		})

		res, err := Lookup(ctx, "example.com")
		require.NoError(t, err)
		assert.Equal(t, SourceWHOIS, res.Source)
		assert.Equal(t, time.Date(2026, 12, 14, 18, 56, 16, 0, time.UTC), res.Expiry)
	})

	t.Run("falls back to WHOIS when the TLD has no RDAP service", func(t *testing.T) {
		fakeRDAP(t, func(http.ResponseWriter, *http.Request) {
			t.Error("registry must not be queried")
		})
		fakeWhois(t, map[string]string{
			"free.io": withReferral("127.0.0.1", "No match for FREE.IO\n"),
		})

		res, err := Lookup(ctx, "free.io")
		assert.ErrorIs(t, err, ErrNotRegistered)
		assert.Equal(t, SourceWHOIS, res.Source)
	})

	t.Run("reports both errors when RDAP and WHOIS fail", func(t *testing.T) {
		fakeRDAP(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		})
		fakeWhois(t, map[string]string{"example.com": "no referral here\n"})

		_, err := Lookup(ctx, "example.com")
		assert.EqualError(t, err, `rdap: unexpected status 429; whois: no IANA referral for "example.com"`)
	})

	t.Run("RDAP not-registered is authoritative, no WHOIS fallback", func(t *testing.T) {
		fakeRDAP(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errorCode":404,"title":"Not Found"}`))
		})

		res, err := Lookup(ctx, "example.com")
		assert.ErrorIs(t, err, ErrNotRegistered)
		assert.False(t, res.Registered)
	})
}

func TestResultLabels(t *testing.T) {
	t.Run("normalizes, deduplicates and drops invalid values", func(t *testing.T) {
		res := &Result{
			Nameservers: []string{" NS1.Example.com. ", "ns1.example.com", "ns.\xff.com", "", "ns2.example.com"},
			Statuses:    []string{" ok ", "ok", "bad\xff", " ", "clientHold"},
		}
		assert.Equal(t, []string{"ns1.example.com", "ns2.example.com"}, res.UniqueNameservers())
		assert.Equal(t, []string{"ok", "clientHold"}, res.UniqueStatuses())
	})

	t.Run("empty result", func(t *testing.T) {
		assert.Empty(t, (&Result{}).UniqueNameservers())
		assert.Empty(t, (&Result{}).UniqueStatuses())
	})
}
