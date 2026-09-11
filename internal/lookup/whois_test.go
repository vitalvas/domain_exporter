package lookup

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const verisignResponse = `   Domain Name: VITALVAS.COM
   Registry Domain ID: 1692118922_DOMAIN_COM-VRSN
   Registrar WHOIS Server: whois.godaddy.com
   Registrar URL: http://www.godaddy.com
   Updated Date: 2026-05-15T05:47:28Z
   Creation Date: 2011-12-14T18:56:16Z
   Registry Expiry Date: 2026-12-14T18:56:16Z
   Registrar: GoDaddy.com, LLC
   Registrar IANA ID: 146
   Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
   Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited
   Name Server: BOB.NS.CLOUDFLARE.COM
   Name Server: EMMA.NS.CLOUDFLARE.COM
   DNSSEC: unsigned
`

func TestParseWhois(t *testing.T) {
	t.Run("verisign com response", func(t *testing.T) {
		res := parseWhois(verisignResponse)

		assert.Equal(t, time.Date(2026, 12, 14, 18, 56, 16, 0, time.UTC), res.Expiry)
		assert.Equal(t, time.Date(2011, 12, 14, 18, 56, 16, 0, time.UTC), res.Created)
		assert.Equal(t, time.Date(2026, 5, 15, 5, 47, 28, 0, time.UTC), res.Updated)
		assert.False(t, res.DNSSEC)
		assert.Equal(t, []string{"bob.ns.cloudflare.com", "emma.ns.cloudflare.com"}, res.Nameservers)
		assert.Equal(t, []string{"clientDeleteProhibited", "clientTransferProhibited"}, res.Statuses)
	})

	t.Run("deduplicates nameservers", func(t *testing.T) {
		res := parseWhois("Name Server: ns1.example.com\nName Server: NS1.EXAMPLE.COM\n")
		assert.Equal(t, []string{"ns1.example.com"}, res.Nameservers)
	})

	t.Run("dnssec signed variants", func(t *testing.T) {
		for _, v := range []string{"signed", "signedDelegation", "yes", "active"} {
			assert.True(t, isSigned(v), v)
		}
		for _, v := range []string{"unsigned", "no", ""} {
			assert.False(t, isSigned(v), v)
		}
	})
}

func TestParseWhoisDate(t *testing.T) {
	cases := map[string]time.Time{
		"2026-12-14T18:56:16Z": time.Date(2026, 12, 14, 18, 56, 16, 0, time.UTC),
		"2026-12-14":           time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
		"14-Dec-2026":          time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			got, ok := parseWhoisDate(in)
			assert.True(t, ok)
			assert.Equal(t, want, got)
		})
	}

	t.Run("unparseable", func(t *testing.T) {
		_, ok := parseWhoisDate("not a date")
		assert.False(t, ok)
	})
}

func TestFindField(t *testing.T) {
	assert.Equal(t, "whois.godaddy.com", findField(verisignResponse, "registrar whois server"))
	assert.Equal(t, "", findField(verisignResponse, "nonexistent"))
}

func TestIsNoMatch(t *testing.T) {
	t.Run("available responses", func(t *testing.T) {
		for _, r := range []string{"No match for EXAMPLE.COM", "NOT FOUND", "Status: AVAILABLE"} {
			assert.True(t, isNoMatch(r), r)
		}
	})
	t.Run("registered response", func(t *testing.T) {
		assert.False(t, isNoMatch(verisignResponse))
	})
}

func TestMerge(t *testing.T) {
	dst := &Result{Created: time.Unix(1, 0)}
	src := &Result{
		Expiry:      time.Unix(2, 0),
		Created:     time.Unix(99, 0),
		Nameservers: []string{"ns.example.com"},
	}
	merge(dst, src)

	assert.Equal(t, time.Unix(2, 0), dst.Expiry, "fills zero field")
	assert.Equal(t, time.Unix(1, 0), dst.Created, "keeps existing field")
	assert.Equal(t, []string{"ns.example.com"}, dst.Nameservers)
}

// fakeWhois starts a local TCP server on 127.0.0.1 that replies with the body
// keyed by the queried domain (case-insensitive). It rewrites whoisPort and
// ianaWhoisServer so all lookup queries hit it, restoring both on cleanup.
func fakeWhois(t *testing.T, replies map[string]string) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)

	origPort, origIANA := whoisPort, ianaWhoisServer
	whoisPort = port
	ianaWhoisServer = "127.0.0.1"
	t.Cleanup(func() {
		whoisPort = origPort
		ianaWhoisServer = origIANA
		_ = ln.Close()
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sc := bufio.NewScanner(c)
				if sc.Scan() {
					q := strings.ToLower(strings.TrimSpace(sc.Text()))
					_, _ = c.Write([]byte(replies[q]))
				}
			}(conn)
		}
	}()
}

func TestWhoisLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	t.Run("registry response has expiry, no referral needed", func(t *testing.T) {
		// Both hops (IANA and registry) query the same fake for "example.com",
		// so one body serves both: it carries the IANA "whois:" referral line
		// AND the registry record. Expiry is present, so no registrar referral.
		fakeWhois(t, map[string]string{
			"example.com": withReferral("127.0.0.1", verisignResponse),
		})

		res, err := whoisLookup(ctx, "example.com")
		require.NoError(t, err)
		assert.True(t, res.Registered)
		assert.Equal(t, SourceWHOIS, res.Source)
		assert.Equal(t, time.Date(2026, 12, 14, 18, 56, 16, 0, time.UTC), res.Expiry)
		assert.Equal(t, []string{"bob.ns.cloudflare.com", "emma.ns.cloudflare.com"}, res.Nameservers)
	})

	t.Run("not registered", func(t *testing.T) {
		fakeWhois(t, map[string]string{
			"free.com": withReferral("127.0.0.1", "No match for FREE.COM\n"),
		})
		res, err := whoisLookup(ctx, "free.com")
		assert.ErrorIs(t, err, ErrNotRegistered)
		assert.False(t, res.Registered)
	})

	t.Run("no IANA referral", func(t *testing.T) {
		fakeWhois(t, map[string]string{
			"weird.tld": "no referral here\n",
		})
		_, err := whoisLookup(ctx, "weird.tld")
		require.Error(t, err)
	})
}
