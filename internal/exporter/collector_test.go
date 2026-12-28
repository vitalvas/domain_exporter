package exporter

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.vitalvas.com/domain_exporter/internal/lookup"
	"go.vitalvas.com/gokit/prometheus"
)

type emitFunc func(chan<- prometheus.Metric)

func (emitFunc) Describe(chan<- *prometheus.Desc) {}

func (f emitFunc) Collect(ch chan<- prometheus.Metric) { f(ch) }

// render returns the sample lines c exposes, without HELP and TYPE comments.
func render(t *testing.T, c prometheus.Collector) []string {
	t.Helper()

	reg := prometheus.NewRegistry()
	require.NoError(t, reg.Register(c))

	var buf strings.Builder
	require.NoError(t, reg.Write(&buf))

	var samples []string
	for line := range strings.Lines(buf.String()) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			samples = append(samples, line)
		}
	}
	return samples
}

func collect(t *testing.T, domain string, res *lookup.Result, err error, dur float64) []string {
	t.Helper()

	return render(t, emitFunc(func(ch chan<- prometheus.Metric) {
		emit(ch, domain, res, err, dur)
	}))
}

func TestBoolVal(t *testing.T) {
	assert.Equal(t, float64(1), boolVal(true))
	assert.Equal(t, float64(0), boolVal(false))
}

func TestCollectorDescribe(t *testing.T) {
	c := NewCollector([]string{"example.com"}, time.Second, lookup.Lookup)
	ch := make(chan *prometheus.Desc, 32)
	c.Describe(ch)
	close(ch)

	n := 0
	for desc := range ch {
		require.NoError(t, desc.Err())
		n++
	}
	assert.Equal(t, 18, n, "all metric descriptors described")
}

func TestCollectorCollect(t *testing.T) {
	fn := func(_ context.Context, _ string) (*lookup.Result, error) {
		return &lookup.Result{Source: lookup.SourceRDAP, Registered: true, Expiry: time.Unix(1000, 0)}, nil
	}
	lines := render(t, NewCollector([]string{"example.com"}, time.Second, fn))

	assert.Contains(t, lines, `domain_probe_success{domain="example.com"} 1`)
	assert.Contains(t, lines, `domain_expiry_timestamp{domain="example.com"} 1000`)
}

func TestEmit(t *testing.T) {
	t.Run("failed lookup: only success=0 and duration", func(t *testing.T) {
		lines := collect(t, "example.com", nil, errors.New("boom"), 1.5)
		assert.ElementsMatch(t, []string{
			`domain_probe_success{domain="example.com"} 0`,
			`domain_probe_duration_seconds{domain="example.com"} 1.5`,
		}, lines)
	})

	t.Run("not registered: success=1, registered=0, no expiry", func(t *testing.T) {
		res := &lookup.Result{Source: lookup.SourceRDAP, Registered: false}
		lines := collect(t, "example.com", res, lookup.ErrNotRegistered, 0.2)
		assert.ElementsMatch(t, []string{
			`domain_probe_duration_seconds{domain="example.com"} 0.2`,
			`domain_probe_success{domain="example.com"} 1`,
			`domain_registered{domain="example.com"} 0`,
			`domain_lookup_source{domain="example.com",source="rdap"} 1`,
		}, lines)
	})

	t.Run("registered: full metric set", func(t *testing.T) {
		res := &lookup.Result{
			Source:      lookup.SourceWHOIS,
			Registered:  true,
			Expiry:      time.Unix(1000, 0),
			Created:     time.Unix(100, 0),
			Updated:     time.Unix(500, 0),
			DNSSEC:      true,
			DSRecords:   []lookup.DSRecord{{KeyTag: 2371, Algorithm: 13, DigestType: 2, Digest: "AB01"}},
			KeyRecords:  []lookup.KeyRecord{{Flags: 257, Protocol: 3, Algorithm: 13, PublicKey: "AA=="}},
			Nameservers: []string{"ns1.example.com", "ns2.example.com"},
			Statuses:    []string{"clientTransferProhibited"},
		}
		lines := collect(t, "example.com", res, nil, 0.3)
		assert.ElementsMatch(t, []string{
			`domain_probe_duration_seconds{domain="example.com"} 0.3`,
			`domain_probe_success{domain="example.com"} 1`,
			`domain_registered{domain="example.com"} 1`,
			`domain_lookup_source{domain="example.com",source="whois"} 1`,
			`domain_dnssec_enabled{domain="example.com"} 1`,
			`domain_dnssec_ds_info{algorithm="13",digest="AB01",digest_type="2",domain="example.com",key_tag="2371"} 1`,
			`domain_dnssec_key_info{algorithm="13",domain="example.com",flags="257",protocol="3",public_key="AA=="} 1`,
			`domain_expiry_timestamp{domain="example.com"} 1000`,
			`domain_created_timestamp{domain="example.com"} 100`,
			`domain_updated_timestamp{domain="example.com"} 500`,
			`domain_nameserver_info{domain="example.com",nameserver="ns1.example.com"} 1`,
			`domain_nameserver_info{domain="example.com",nameserver="ns2.example.com"} 1`,
			`domain_status_info{domain="example.com",status="clientTransferProhibited"} 1`,
		}, lines)
	})

	t.Run("registrar data has its own metrics", func(t *testing.T) {
		res := &lookup.Result{
			Source:        lookup.SourceRDAP,
			Registered:    true,
			Expiry:        time.Unix(2000, 0),
			RegistrarName: "Example Registrar, LLC",
			RegistrarID:   "146",
			Registrar: &lookup.Result{
				Expiry:      time.Unix(1000, 0),
				DSRecords:   []lookup.DSRecord{{KeyTag: 1, Algorithm: 13, DigestType: 2, Digest: "AB01"}},
				Nameservers: []string{"NS1.example.com."},
				Statuses:    []string{"ok"},
			},
		}
		lines := collect(t, "example.com", res, nil, 0)
		assert.Subset(t, lines, []string{
			`domain_expiry_timestamp{domain="example.com"} 2000`,
			`domain_registrar_info{domain="example.com",iana_id="146",registrar="Example Registrar, LLC"} 1`,
			`domain_registrar_probe_success{domain="example.com"} 1`,
			`domain_registrar_expiry_timestamp{domain="example.com"} 1000`,
			`domain_registrar_dnssec_ds_info{algorithm="13",digest="AB01",digest_type="2",domain="example.com",key_tag="1"} 1`,
			`domain_registrar_nameserver_info{domain="example.com",nameserver="ns1.example.com"} 1`,
			`domain_registrar_status_info{domain="example.com",status="ok"} 1`,
		})
	})

	t.Run("registrar failure keeps the domain successful", func(t *testing.T) {
		res := &lookup.Result{Registered: true, RegistrarErr: errors.New("boom")}
		lines := collect(t, "example.com", res, nil, 0)
		assert.Contains(t, lines, `domain_probe_success{domain="example.com"} 1`)
		assert.Contains(t, lines, `domain_registrar_probe_success{domain="example.com"} 0`)
	})

	t.Run("no registrar metrics without a registrar", func(t *testing.T) {
		for _, l := range collect(t, "example.com", &lookup.Result{Registered: true}, nil, 0) {
			assert.NotContains(t, l, "domain_registrar_")
		}
	})

	t.Run("zero timestamps are omitted", func(t *testing.T) {
		res := &lookup.Result{Source: lookup.SourceRDAP, Registered: true}
		for _, l := range collect(t, "example.com", res, nil, 0.1) {
			assert.NotContains(t, l, "domain_expiry_timestamp")
			assert.NotContains(t, l, "domain_created_timestamp")
			assert.NotContains(t, l, "domain_updated_timestamp")
		}
	})

	t.Run("invalid domain label is skipped", func(t *testing.T) {
		assert.Empty(t, collect(t, "bad\xff", nil, nil, 0))
	})
}

func TestDuplicateMetrics(t *testing.T) {
	calls := 0
	c := NewCollector([]string{"example.com", "EXAMPLE.COM."}, time.Second, func(context.Context, string) (*lookup.Result, error) {
		calls++
		return &lookup.Result{Registered: true, Nameservers: []string{"ns.example.com", "NS.EXAMPLE.COM."}, Statuses: []string{"ok", " ok "}}, nil
	})

	seen := make(map[string]bool)
	for _, line := range render(t, c) {
		series := line[:strings.LastIndexByte(line, ' ')]
		assert.False(t, seen[series], "duplicate series %s", series)
		seen[series] = true
	}
	assert.True(t, seen[`domain_nameserver_info{domain="example.com",nameserver="ns.example.com"}`])
	assert.True(t, seen[`domain_status_info{domain="example.com",status="ok"}`])
	assert.Equal(t, 1, calls)
}

func TestInvalidUpstreamLabelsAreSkipped(t *testing.T) {
	lines := collect(t, "example.com", &lookup.Result{
		Registered:  true,
		Nameservers: []string{"ns.example.com", "ns.\xff.com"},
		Statuses:    []string{"ok", "bad\xff"},
	}, nil, 0)
	assert.Contains(t, lines, `domain_nameserver_info{domain="example.com",nameserver="ns.example.com"} 1`)
	assert.Contains(t, lines, `domain_status_info{domain="example.com",status="ok"} 1`)
	for _, line := range lines {
		assert.NotContains(t, line, "\xff")
		assert.NotContains(t, line, "bad")
	}
}

func TestNilResult(t *testing.T) {
	assert.Contains(t, collect(t, "example.com", nil, nil, 0), `domain_probe_success{domain="example.com"} 0`)
}
