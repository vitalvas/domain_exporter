package lookup

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRDAPSecureDNS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		secureDNS string
		ds        []DSRecord
		keys      []KeyRecord
	}{
		{
			name: "DS and key data",
			secureDNS: `{"delegationSigned":true,
				"dsData":[{"keyTag":2371,"algorithm":13,"digestType":2,"digest":"ab01"}],
				"keyData":[{"flags":257,"protocol":3,"algorithm":13,"publicKey":"mdss WQ=="}]}`,
			ds:   []DSRecord{{KeyTag: 2371, Algorithm: 13, DigestType: 2, Digest: "AB01"}},
			keys: []KeyRecord{{Flags: 257, Protocol: 3, Algorithm: 13, PublicKey: "mdssWQ=="}},
		},
		{
			name: "duplicates and malformed entries are dropped, the rest is kept",
			secureDNS: `{"delegationSigned":true,
				"dsData":[
					{"keyTag":1,"algorithm":13,"digestType":2,"digest":"AB01"},
					{"keyTag":1,"algorithm":13,"digestType":2,"digest":"ab 01"},
					{"keyTag":"x","algorithm":13,"digestType":2,"digest":"AB02"},
					{"keyTag":70000,"algorithm":13,"digestType":2,"digest":"AB03"},
					{"keyTag":2,"algorithm":13,"digestType":2,"digest":"not hex"},
					{"keyTag":3,"algorithm":13,"digestType":2},
					null
				],
				"keyData":[
					{"flags":257,"protocol":3,"algorithm":13,"publicKey":"AA=="},
					{"flags":257,"protocol":3,"algorithm":13,"publicKey":"AA=="},
					{"flags":257,"protocol":3,"algorithm":13}
				]}`,
			ds:   []DSRecord{{KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "AB01"}},
			keys: []KeyRecord{{Flags: 257, Protocol: 3, Algorithm: 13, PublicKey: "AA=="}},
		},
		{name: "wrong types do not fail the lookup", secureDNS: `{"delegationSigned":true,"dsData":{},"keyData":"x"}`},
		{name: "no key material", secureDNS: `{"delegationSigned":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(rdapBody, `{"delegationSigned": true}`, tc.secureDNS, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			res, err := rdapLookupAt(context.Background(), baseURL(srv), "example.com")
			require.NoError(t, err)
			assert.True(t, res.DNSSEC)
			assert.Equal(t, tc.ds, res.DSRecords)
			assert.Equal(t, tc.keys, res.KeyRecords)
		})
	}
}

func TestWhoisDSRecords(t *testing.T) {
	res := parseWhois(strings.Join([]string{
		"DNSSEC: signedDelegation",
		"DNSSEC DS Data: 2371 13 2 ab01",
		"DNSSEC DS Data: 2371 13 2 AB 01",
		"DNSSEC DS Data: 42 8 2 FF",
		"DNSSEC DS Data: 42 8 2",
		"DNSSEC DS Data: 42 300 2 FF",
		"DNSSEC DS Data: unavailable",
	}, "\r\n"))
	assert.True(t, res.DNSSEC)
	assert.Equal(t, []DSRecord{
		{KeyTag: 2371, Algorithm: 13, DigestType: 2, Digest: "AB01"},
		{KeyTag: 42, Algorithm: 8, DigestType: 2, Digest: "FF"},
	}, res.DSRecords)
}

func FuzzParseDS(f *testing.F) {
	for _, seed := range []string{"2371 13 2 AB01", "1 2 3 a b", "", "1 2 3", "70000 1 1 AA", "1 1 1 \xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, val string) {
		for _, ds := range appendDS(nil, parseDS(val)) {
			raw, err := hex.DecodeString(ds.Digest)
			require.NoError(t, err)
			assert.NotEmpty(t, raw)
			assert.Equal(t, strings.ToUpper(ds.Digest), ds.Digest)
		}
	})
}
