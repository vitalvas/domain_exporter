package lookup

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	t.Run("uses RDAP when available", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(rdapBody))
		}))
		defer srv.Close()

		orig := rdapBaseURL
		rdapBaseURL = baseURL(srv)
		defer func() { rdapBaseURL = orig }()

		res, err := Lookup(ctx, "example.com")
		require.NoError(t, err)
		assert.Equal(t, SourceRDAP, res.Source)
	})

	t.Run("falls back to WHOIS when RDAP errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		orig := rdapBaseURL
		rdapBaseURL = baseURL(srv)
		defer func() { rdapBaseURL = orig }()

		fakeWhois(t, map[string]string{
			"example.com": withReferral("127.0.0.1", verisignResponse),
		})

		res, err := Lookup(ctx, "example.com")
		require.NoError(t, err)
		assert.Equal(t, SourceWHOIS, res.Source)
		assert.Equal(t, time.Date(2026, 12, 14, 18, 56, 16, 0, time.UTC), res.Expiry)
	})

	t.Run("RDAP not-registered is authoritative, no WHOIS fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errorCode":404,"title":"Not Found"}`))
		}))
		defer srv.Close()

		orig := rdapBaseURL
		rdapBaseURL = baseURL(srv)
		defer func() { rdapBaseURL = orig }()

		res, err := Lookup(ctx, "example.com")
		assert.ErrorIs(t, err, ErrNotRegistered)
		assert.False(t, res.Registered)
	})
}
