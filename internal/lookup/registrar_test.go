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

const registrarEntity = `{
  "roles": ["registrar"],
  "port43": "127.0.0.1",
  "publicIds": [{"type": "IANA Registrar ID", "identifier": "146"}],
  "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, LLC"]]]
}`

// registryBody adds registrar details to the plain RDAP response.
func registryBody(entities, links string) string {
	extra := fmt.Sprintf(`"entities": %s, "links": %s, "objectClassName": "domain",`, entities, links)
	return strings.Replace(rdapBody, `"objectClassName": "domain",`, extra, 1)
}

func relatedLink(target string) string {
	return fmt.Sprintf(`[
		{"rel": "self", "type": "application/rdap+json", "href": "https://registry.example/"},
		{"rel": "related", "type": "text/html", "href": "https://www.example/"},
		{"rel": "related", "type": "application/rdap+json", "href": %q}
	]`, target)
}

func serveBody(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

const registrarsCSV = `"ID",Registrar Name,Status,RDAP Base URL
146,"Example Registrar, LLC",Accredited,%s
376,Reserved,Reserved,
`

// fakeRegistrars serves a registrar list in which ID 146 has an RDAP server and
// ID 376 has none.
func fakeRegistrars(t *testing.T, domainHandler http.HandlerFunc) {
	t.Helper()

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	mux.HandleFunc("/registrars.csv", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, registrarsCSV, fmt.Sprintf("%s/rdap", srv.URL))
	})
	mux.HandleFunc("/rdap/domain/", domainHandler)

	orig := registrarBootstrap
	registrarBootstrap = newBootstrap(fmt.Sprintf("%s/registrars.csv", srv.URL), parseRegistrars)
	t.Cleanup(func() {
		registrarBootstrap = orig
		srv.Close()
	})
}

func TestParseRegistrars(t *testing.T) {
	t.Run("reads servers by ID", func(t *testing.T) {
		got, err := parseRegistrars(fmt.Appendf(nil, registrarsCSV, "https://rdap.example/v1/"))
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"146": "https://rdap.example/v1/"}, got)
	})

	for name, body := range map[string]string{
		"empty":             "",
		"malformed CSV":     "ID,\"Name\n",
		"unexpected header": "ID,Name\n146,Example\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseRegistrars([]byte(body))
			assert.Error(t, err)
		})
	}
}

func TestRegistrarByID(t *testing.T) {
	t.Run("finds the RDAP server when the registry gives no link", func(t *testing.T) {
		var path string
		fakeRegistrars(t, func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			_, _ = w.Write([]byte(rdapBody))
		})
		get := WithRegistrar(func(context.Context, string) (*Result, error) {
			return &Result{Registered: true, Source: SourceWHOIS, RegistrarID: "146"}, nil
		}, time.Hour)

		res, err := get(t.Context(), "example.com")
		require.NoError(t, err)
		require.NoError(t, res.RegistrarErr)
		assert.Equal(t, SourceRDAP, res.Registrar.Source)
		assert.Equal(t, "/rdap/domain/example.com", path)
	})

	t.Run("prefers the registry's link", func(t *testing.T) {
		fakeRegistrars(t, func(http.ResponseWriter, *http.Request) {
			t.Error("the listed server must not be queried")
		})
		srv := serveBody(t, http.StatusOK, rdapBody)

		_, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL, registrarID: "146"})
		require.NoError(t, err)
	})

	t.Run("uses WHOIS for a registrar without an RDAP server", func(t *testing.T) {
		fakeRegistrars(t, http.NotFound)
		fakeWhois(t, map[string]string{
			"example.com": "Domain Name: example.com\nRegistrar Registration Expiration Date: 2025-12-14T18:56:16Z\n",
		})

		res, err := registrarLookup(t.Context(), referral{domain: "example.com", registrarID: "376", whoisServer: "127.0.0.1"})
		require.NoError(t, err)
		assert.Equal(t, SourceWHOIS, res.Source)
	})

	t.Run("no server at all", func(t *testing.T) {
		fakeRegistrars(t, http.NotFound)
		_, err := registrarLookup(t.Context(), referral{domain: "example.com", registrarID: "376"})
		assert.EqualError(t, err, `registrar: rdap: no service for registrar "376"`)
	})
}

func TestRDAPRegistrar(t *testing.T) {
	t.Run("name, id and referral", func(t *testing.T) {
		entities := fmt.Sprintf(`[{"roles":["abuse"]}, "malformed", %s]`, registrarEntity)
		srv := serveBody(t, http.StatusOK, registryBody(entities, relatedLink("https://registrar.example/domain/example.com")))

		res, err := rdapLookupAt(t.Context(), baseURL(srv), "example.com")
		require.NoError(t, err)
		assert.Equal(t, "Example Registrar, LLC", res.RegistrarName)
		assert.Equal(t, "146", res.RegistrarID)
		assert.Equal(t, "https://registrar.example/domain/example.com", res.registrarRDAP)
		assert.Equal(t, "127.0.0.1", res.registrarWHOIS)
	})

	for name, entity := range map[string]string{
		"no vcard":        `{"roles":["registrar"]}`,
		"short vcard":     `{"roles":["registrar"],"vcardArray":["vcard"]}`,
		"malformed vcard": `{"roles":["registrar"],"vcardArray":["vcard",[["fn"],["fn",{},"text",5],"x"]]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := serveBody(t, http.StatusOK, registryBody(fmt.Sprintf("[%s]", entity), `{}`))
			res, err := rdapLookupAt(t.Context(), baseURL(srv), "example.com")
			require.NoError(t, err)
			assert.Empty(t, res.RegistrarName)
			assert.Empty(t, res.registrarRDAP)
		})
	}
}

func TestWhoisRegistrar(t *testing.T) {
	res := parseWhois(strings.Join([]string{
		"Registrar: Example Registrar, LLC",
		"Registrar IANA ID: 146",
		"Registrar WHOIS Server: whois.registrar.example",
		"Registry Expiry Date: 2026-12-14T18:56:16Z",
		"Registrar Registration Expiration Date: 2025-12-14T18:56:16Z",
	}, "\n"))

	assert.Equal(t, "Example Registrar, LLC", res.RegistrarName)
	assert.Equal(t, "146", res.RegistrarID)
	assert.Equal(t, "whois.registrar.example", res.registrarWHOIS)
	assert.Equal(t, 2026, res.Expiry.Year(), "the registrar date must not replace the registry date")
	assert.Equal(t, 2025, res.registrarExpiry.Year())
}

func TestRegistrarLookup(t *testing.T) {
	t.Run("prefers the registrar expiration event", func(t *testing.T) {
		body := strings.Replace(rdapBody, `"events": [`,
			`"events": [{"eventAction": "registrar expiration", "eventDate": "2025-12-14T18:56:16Z"},`, 1)
		srv := serveBody(t, http.StatusOK, body)

		res, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL})
		require.NoError(t, err)
		assert.Equal(t, SourceRDAP, res.Source)
		assert.Equal(t, 2025, res.Expiry.Year())
	})

	t.Run("uses the plain expiration otherwise", func(t *testing.T) {
		srv := serveBody(t, http.StatusOK, rdapBody)
		res, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL})
		require.NoError(t, err)
		assert.Equal(t, 2026, res.Expiry.Year())
	})

	t.Run("adds the client prefix to unprefixed locks", func(t *testing.T) {
		body := `{"objectClassName": "domain", "ldhName": "example.com", "status": [
			"delete prohibited", "renew prohibited", "transfer prohibited", "update prohibited",
			"client transfer prohibited", "server delete prohibited", "active"]}`
		srv := serveBody(t, http.StatusOK, body)

		res, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL})
		require.NoError(t, err)
		assert.Equal(t, []string{
			"clientDeleteProhibited", "clientRenewProhibited", "clientTransferProhibited", "clientUpdateProhibited",
			"clientTransferProhibited", "serverDeleteProhibited", "ok",
		}, res.Statuses)
	})

	t.Run("falls back to the registrar WHOIS server", func(t *testing.T) {
		srv := serveBody(t, http.StatusInternalServerError, "")
		fakeWhois(t, map[string]string{
			"example.com": "Domain Name: example.com\nRegistrar Registration Expiration Date: 2025-12-14T18:56:16Z\n",
		})

		res, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL, whoisServer: "127.0.0.1"})
		require.NoError(t, err)
		assert.Equal(t, SourceWHOIS, res.Source)
		assert.Equal(t, 2025, res.Expiry.Year())
	})

	t.Run("reports every failure", func(t *testing.T) {
		srv := serveBody(t, http.StatusInternalServerError, "")
		fakeWhois(t, map[string]string{"example.com": "Rate limit exceeded"})

		_, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL, whoisServer: "127.0.0.1"})
		assert.EqualError(t, err, "registrar: rdap: unexpected status 500; whois: response contains no registration record")
	})

	t.Run("a missing record is a failure, not an available domain", func(t *testing.T) {
		srv := serveBody(t, http.StatusNotFound, `{"errorCode":404}`)
		_, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL})
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNotRegistered)
	})

	t.Run("a slow registrar is a cacheable failure", func(t *testing.T) {
		orig := registrarTimeout
		registrarTimeout = 20 * time.Millisecond
		defer func() { registrarTimeout = orig }()

		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
		defer srv.Close()
		defer close(release)

		_, err := registrarLookup(t.Context(), referral{domain: "example.com", rdapURL: srv.URL})
		require.Error(t, err)
		assert.NotErrorIs(t, err, context.DeadlineExceeded)
	})
}

func TestWithRegistrar(t *testing.T) {
	t.Run("keeps registry and registrar data apart", func(t *testing.T) {
		srv := serveBody(t, http.StatusOK, strings.Replace(rdapBody, "2026-12-14", "2025-12-14", 1))
		registry := &Result{Registered: true, Expiry: time.Unix(1000, 0), registrarRDAP: srv.URL}
		get := WithRegistrar(func(context.Context, string) (*Result, error) { return registry, nil }, time.Hour)

		res, err := get(t.Context(), "example.com")
		require.NoError(t, err)
		require.NoError(t, res.RegistrarErr)
		assert.Equal(t, time.Unix(1000, 0), res.Expiry)
		assert.Equal(t, 2025, res.Registrar.Expiry.Year())
		assert.Nil(t, registry.Registrar, "the shared registry result must not change")
	})

	t.Run("a registrar failure does not fail the domain and is cached", func(t *testing.T) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()
		get := WithRegistrar(func(context.Context, string) (*Result, error) {
			return &Result{Registered: true, registrarRDAP: srv.URL}, nil
		}, time.Hour)

		for range 2 {
			res, err := get(t.Context(), "example.com")
			require.NoError(t, err)
			assert.True(t, res.Registered)
			assert.Nil(t, res.Registrar)
			assert.Error(t, res.RegistrarErr)
		}
		assert.Equal(t, 1, calls)
	})

	t.Run("no registrar server", func(t *testing.T) {
		get := WithRegistrar(func(context.Context, string) (*Result, error) {
			return &Result{Registered: true, RegistrarName: "Example"}, nil
		}, time.Hour)
		res, err := get(t.Context(), "example.com")
		require.NoError(t, err)
		assert.Equal(t, "Example", res.RegistrarName)
		assert.Nil(t, res.Registrar)
		assert.NoError(t, res.RegistrarErr)
	})

	t.Run("registry errors pass through", func(t *testing.T) {
		for _, wantErr := range []error{ErrNotRegistered, errors.New("boom")} {
			get := WithRegistrar(func(context.Context, string) (*Result, error) { return nil, wantErr }, time.Hour)
			_, err := get(t.Context(), "example.com")
			assert.ErrorIs(t, err, wantErr)
		}
	})
}
