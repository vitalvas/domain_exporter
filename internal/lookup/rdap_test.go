package lookup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// baseURL returns the RDAP base path (trailing slash) for a test server.
func baseURL(srv *httptest.Server) string {
	return fmt.Sprintf("%s/", srv.URL)
}

// withReferral prepends the IANA "whois:" referral line to a WHOIS body so the
// same fake server can serve both the IANA and registry hops.
func withReferral(server, body string) string {
	return fmt.Sprintf("whois: %s\n%s", server, body)
}

const rdapBody = `{
  "objectClassName": "domain",
  "ldhName": "example.com",
  "events": [
    {"eventAction": "registration", "eventDate": "2011-12-14T18:56:16Z"},
    {"eventAction": "last changed", "eventDate": "2026-05-15T05:47:28Z"},
    {"eventAction": "expiration", "eventDate": "2026-12-14T18:56:16Z"}
  ],
  "nameservers": [
    {"ldhName": "BOB.NS.CLOUDFLARE.COM"},
    {"ldhName": "EMMA.NS.CLOUDFLARE.COM"}
  ],
  "status": ["client transfer prohibited"],
  "secureDNS": {"delegationSigned": true}
}`

func TestRDAPParse(t *testing.T) {
	t.Run("registered domain", func(t *testing.T) {
		var gotUA, gotAccept string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotUA = r.Header.Get("User-Agent")
			gotAccept = r.Header.Get("Accept")
			_, _ = w.Write([]byte(rdapBody))
		}))
		defer srv.Close()

		res, err := rdapLookupAt(context.Background(), baseURL(srv), "example.com")
		require.NoError(t, err)

		assert.Equal(t, userAgent, gotUA)
		assert.Equal(t, "application/rdap+json", gotAccept)
		assert.True(t, res.Registered)
		assert.Equal(t, SourceRDAP, res.Source)
		assert.Equal(t, time.Date(2026, 12, 14, 18, 56, 16, 0, time.UTC), res.Expiry)
		assert.Equal(t, time.Date(2011, 12, 14, 18, 56, 16, 0, time.UTC), res.Created)
		assert.Equal(t, time.Date(2026, 5, 15, 5, 47, 28, 0, time.UTC), res.Updated)
		assert.True(t, res.DNSSEC)
		assert.Equal(t, []string{"bob.ns.cloudflare.com", "emma.ns.cloudflare.com"}, res.Nameservers)
		assert.Equal(t, []string{"client transfer prohibited"}, res.Statuses)
	})

	t.Run("not registered returns ErrNotRegistered", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errorCode":404,"title":"Not Found"}`))
		}))
		defer srv.Close()

		res, err := rdapLookupAt(context.Background(), baseURL(srv), "example.com")
		assert.ErrorIs(t, err, ErrNotRegistered)
		assert.False(t, res.Registered)
	})

	t.Run("404 with no-service title is not ErrNotRegistered", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errorCode":404,"title":"No RDAP service is available for this resource"}`))
		}))
		defer srv.Close()

		_, err := rdapLookupAt(context.Background(), baseURL(srv), "ngdns.io")
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNotRegistered, "must fall through to WHOIS")
	})

	t.Run("server error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		_, err := rdapLookupAt(context.Background(), baseURL(srv), "example.com")
		require.Error(t, err)
		assert.False(t, errors.Is(err, ErrNotRegistered))
	})
}

func TestRDAPRejectsInvalidResponses(t *testing.T) {
	for _, tc := range []struct {
		body   string
		status int
	}{
		{"{}", 200}, {"null", 200}, {`{"objectClassName":"entity"}`, 200},
		{fmt.Sprintf("%s trailing", rdapBody), 200}, {strings.Repeat("x", maxResponseBytes+1), 200},
		{"<html>proxy not found</html>", 404},
		{"", 404}, {"{}", 404}, {"null", 404}, {`{"errorCode":500}`, 404},
		{`{"objectClassName":"domain"}`, 200},
		{strings.Replace(rdapBody, `"ldhName": "example.com"`, `"ldhName": "other.com"`, 1), 200},
	} {
		t.Run(fmt.Sprintf("%d-%.30s", tc.status, tc.body), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := rdapLookupAt(context.Background(), baseURL(srv), "example.com")
			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrNotRegistered)
		})
	}
}
