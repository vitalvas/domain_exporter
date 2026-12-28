package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.vitalvas.com/domain_exporter/internal/lookup"
)

func connect(t *testing.T, domains []string, timeout time.Duration, fn lookup.Func) *mcp.ClientSession {
	t.Helper()

	srv := httptest.NewServer(NewHandler(domains, timeout, fn, "1.2.3"))
	t.Cleanup(srv.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
		Endpoint:             srv.URL,
		DisableStandaloneSSE: true,
	}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, session.Close()) })
	return session
}

func call(t *testing.T, session *mcp.ClientSession, tool string, args map[string]any) *mcp.CallToolResult {
	t.Helper()

	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: tool, Arguments: args})
	require.NoError(t, err)
	return res
}

func structured(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()

	require.False(t, res.IsError, "unexpected tool error: %v", res.GetError())
	data, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	return string(data)
}

func errorText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()

	require.True(t, res.IsError)
	require.Len(t, res.Content, 1)
	text, ok := res.Content[0].(*mcp.TextContent)
	require.True(t, ok)
	return text.Text
}

func TestServerVersion(t *testing.T) {
	session := connect(t, nil, time.Second, nil)
	assert.Equal(t, "1.2.3", session.InitializeResult().ServerInfo.Version)
}

func TestTools(t *testing.T) {
	session := connect(t, nil, time.Second, nil)
	res, err := session.ListTools(t.Context(), nil)
	require.NoError(t, err)

	names := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
		assert.NotEmpty(t, tool.Description)
	}
	assert.ElementsMatch(t, []string{"domain_lookup", "domain_list"}, names)
}

func TestDomainLookup(t *testing.T) {
	t.Run("registered domain returns the full record", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(_ context.Context, domain string) (*lookup.Result, error) {
			assert.Equal(t, "example.com", domain)
			return &lookup.Result{
				Source:      lookup.SourceRDAP,
				Registered:  true,
				Created:     time.Unix(100, 0).UTC(),
				Updated:     time.Unix(500, 0).UTC(),
				Expiry:      time.Unix(1000, 0).UTC(),
				DNSSEC:      true,
				DSRecords:   []lookup.DSRecord{{KeyTag: 2371, Algorithm: 13, DigestType: 2, Digest: "AB01"}},
				KeyRecords:  []lookup.KeyRecord{{Flags: 257, Protocol: 3, Algorithm: 13, PublicKey: "AA=="}},
				Nameservers: []string{"NS1.EXAMPLE.COM.", "ns1.example.com"},
				Statuses:    []string{"ok"},
			}, nil
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "EXAMPLE.com."})
		assert.JSONEq(t, `{
			"domain": "example.com",
			"registered": true,
			"source": "rdap",
			"created": "1970-01-01T00:01:40Z",
			"updated": "1970-01-01T00:08:20Z",
			"expiry": "1970-01-01T00:16:40Z",
			"dnssec": true,
			"dnssec_ds": [{"key_tag": 2371, "algorithm": 13, "digest_type": 2, "digest": "AB01"}],
			"dnssec_keys": [{"flags": 257, "protocol": 3, "algorithm": 13, "public_key": "AA=="}],
			"nameservers": ["ns1.example.com"],
			"statuses": ["ok"]
		}`, structured(t, res))
	})

	t.Run("absent fields are omitted", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			return &lookup.Result{Source: lookup.SourceWHOIS, Registered: true}, nil
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.JSONEq(t, `{"domain":"example.com","registered":true,"source":"whois","dnssec":false}`, structured(t, res))
	})

	t.Run("registrar data is a separate section", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			return &lookup.Result{
				Source:        lookup.SourceRDAP,
				Registered:    true,
				Expiry:        time.Unix(1000, 0).UTC(),
				RegistrarName: "Example Registrar, LLC",
				RegistrarID:   "146",
				Registrar: &lookup.Result{
					Source:      lookup.SourceWHOIS,
					Updated:     time.Unix(500, 0).UTC(),
					Expiry:      time.Unix(100, 0).UTC(),
					DSRecords:   []lookup.DSRecord{{KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "AB01"}},
					Nameservers: []string{"ns1.example.com"},
					Statuses:    []string{"ok"},
				},
			}, nil
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.JSONEq(t, `{
			"domain": "example.com",
			"registered": true,
			"source": "rdap",
			"expiry": "1970-01-01T00:16:40Z",
			"dnssec": false,
			"registrar": {
				"name": "Example Registrar, LLC",
				"iana_id": "146",
				"source": "whois",
				"updated": "1970-01-01T00:08:20Z",
				"expiry": "1970-01-01T00:01:40Z",
				"dnssec_ds": [{"key_tag": 1, "algorithm": 13, "digest_type": 2, "digest": "AB01"}],
				"nameservers": ["ns1.example.com"],
				"statuses": ["ok"]
			}
		}`, structured(t, res))
	})

	t.Run("registrar failure is reported inside its section", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			return &lookup.Result{Registered: true, RegistrarName: "Example", RegistrarErr: errors.New("boom")}, nil
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.JSONEq(t, `{"domain":"example.com","registered":true,"dnssec":false,
			"registrar":{"name":"Example","error":"boom"}}`, structured(t, res))
	})

	t.Run("unregistered domain is a normal result", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			return &lookup.Result{Source: lookup.SourceRDAP}, lookup.ErrNotRegistered
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.JSONEq(t, `{"domain":"example.com","registered":false,"source":"rdap"}`, structured(t, res))
	})

	t.Run("invalid domain is a tool error without a lookup", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			t.Error("lookup must not run")
			return nil, nil
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "https://example.com"})
		assert.NotEmpty(t, errorText(t, res))
	})

	t.Run("failed lookup is a tool error", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			return nil, errors.New("boom")
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.Equal(t, "lookup example.com: boom", errorText(t, res))
	})

	t.Run("missing result is a tool error", func(t *testing.T) {
		session := connect(t, nil, time.Second, func(context.Context, string) (*lookup.Result, error) {
			return nil, nil
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.Equal(t, "lookup example.com: no data", errorText(t, res))
	})

	t.Run("lookup is bound by the timeout", func(t *testing.T) {
		session := connect(t, nil, 10*time.Millisecond, func(ctx context.Context, _ string) (*lookup.Result, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		res := call(t, session, "domain_lookup", map[string]any{"domain": "example.com"})
		assert.Contains(t, errorText(t, res), context.DeadlineExceeded.Error())
	})
}

func TestDomainList(t *testing.T) {
	t.Run("no configured domains", func(t *testing.T) {
		res := call(t, connect(t, nil, time.Second, nil), "domain_list", nil)
		assert.JSONEq(t, `{"domains":[]}`, structured(t, res))
	})

	t.Run("a failed domain does not hide the others", func(t *testing.T) {
		domains := []string{"a.com", "bad.com", "c.com"}
		session := connect(t, domains, time.Second, func(_ context.Context, domain string) (*lookup.Result, error) {
			if domain == "bad.com" {
				return nil, errors.New("boom")
			}
			return &lookup.Result{Source: lookup.SourceRDAP, Registered: true}, nil
		})
		res := call(t, session, "domain_list", nil)
		assert.JSONEq(t, `{"domains":[
			{"domain":"a.com","registered":true,"source":"rdap","dnssec":false},
			{"domain":"bad.com","error":"lookup bad.com: boom"},
			{"domain":"c.com","registered":true,"source":"rdap","dnssec":false}
		]}`, structured(t, res))
	})

	t.Run("runs five lookups at once and keeps config order", func(t *testing.T) {
		domains := make([]string, 0, 12)
		for i := range 12 {
			domains = append(domains, fmt.Sprintf("d%d.com", i))
		}

		var mu sync.Mutex
		active := 0
		peak := 0
		full := make(chan struct{})
		session := connect(t, domains, 3*time.Second, func(ctx context.Context, _ string) (*lookup.Result, error) {
			mu.Lock()
			active++
			if active > peak {
				peak = active
				if peak == 5 {
					close(full)
				}
			}
			mu.Unlock()
			defer func() {
				mu.Lock()
				active--
				mu.Unlock()
			}()

			select {
			case <-full:
				return &lookup.Result{Registered: true}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})

		var out struct {
			Domains []struct {
				Domain string `json:"domain"`
				Error  string `json:"error"`
			} `json:"domains"`
		}
		require.NoError(t, json.Unmarshal([]byte(structured(t, call(t, session, "domain_list", nil))), &out))

		got := make([]string, 0, len(out.Domains))
		for _, d := range out.Domains {
			assert.Empty(t, d.Error)
			got = append(got, d.Domain)
		}
		assert.Equal(t, domains, got)
		assert.Equal(t, 5, peak)
	})
}

func TestHandlerAcceptsForwardedHost(t *testing.T) {
	srv := httptest.NewServer(NewHandler(nil, time.Second, nil, "1.2.3"))
	defer srv.Close()

	body := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, body)
	require.NoError(t, err)
	req.Host = "exporter.example.com"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, resp.Header.Get("Content-Type"), "application/json")
	assert.Contains(t, string(data), "domain_lookup")
}
