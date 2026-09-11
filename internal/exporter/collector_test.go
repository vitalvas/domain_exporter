package exporter

import (
	"context"
	"errors"
	"fmt"
	"github.com/stretchr/testify/require"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"github.com/vitalvas/domain_exporter/internal/lookup"
)

// render turns a collected metric into a stable "name{k=v,...} value" string.
func render(m prometheus.Metric) string {
	var d dto.Metric
	_ = m.Write(&d)

	desc := m.Desc().String()
	name := desc[strings.Index(desc, `fqName: "`)+len(`fqName: "`):]
	name = name[:strings.IndexByte(name, '"')]

	var labels []string
	for _, lp := range d.GetLabel() {
		labels = append(labels, fmt.Sprintf("%s=%s", lp.GetName(), lp.GetValue()))
	}
	sort.Strings(labels)

	val := d.GetGauge().GetValue()
	return fmt.Sprintf("%s{%s} %s", name, strings.Join(labels, ","), trimFloat(val))
}

func trimFloat(f float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.4f", f), "0"), ".")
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
	for range ch {
		n++
	}
	assert.Equal(t, 10, n, "all metric descriptors described")
}

func TestCollectorCollect(t *testing.T) {
	fn := func(_ context.Context, _ string) (*lookup.Result, error) {
		return &lookup.Result{Source: lookup.SourceRDAP, Registered: true, Expiry: time.Unix(1000, 0)}, nil
	}
	c := NewCollector([]string{"example.com"}, time.Second, fn)

	ch := make(chan prometheus.Metric, 32)
	c.Collect(ch)
	close(ch)

	var lines []string
	for m := range ch {
		lines = append(lines, render(m))
	}
	assert.Contains(t, lines, `domain_probe_success{domain=example.com} 1`)
	assert.Contains(t, lines, `domain_expiry_timestamp{domain=example.com} 1000`)
}

// collect drains emit into a slice of rendered "name{labels} value" lines.
func collect(domain string, res *lookup.Result, err error, dur float64) []string {
	ch := make(chan prometheus.Metric, 32)
	emit(ch, domain, res, err, dur)
	close(ch)

	var out []string
	for m := range ch {
		out = append(out, render(m))
	}
	return out
}

func TestEmit(t *testing.T) {
	t.Run("failed lookup: only success=0 and duration", func(t *testing.T) {
		lines := collect("example.com", nil, errors.New("boom"), 1.5)
		assert.Contains(t, lines, `domain_probe_success{domain=example.com} 0`)
		assert.Contains(t, lines, `domain_probe_duration_seconds{domain=example.com} 1.5`)
		for _, l := range lines {
			assert.NotContains(t, l, "domain_registered")
		}
	})

	t.Run("not registered: success=1, registered=0, no expiry", func(t *testing.T) {
		res := &lookup.Result{Source: lookup.SourceRDAP, Registered: false}
		lines := collect("example.com", res, lookup.ErrNotRegistered, 0.2)
		assert.Contains(t, lines, `domain_probe_success{domain=example.com} 1`)
		assert.Contains(t, lines, `domain_registered{domain=example.com} 0`)
		assert.Contains(t, lines, `domain_lookup_source{domain=example.com,source=rdap} 1`)
		for _, l := range lines {
			assert.NotContains(t, l, "domain_expiry_timestamp")
		}
	})

	t.Run("registered: full metric set", func(t *testing.T) {
		res := &lookup.Result{
			Source:      lookup.SourceWHOIS,
			Registered:  true,
			Expiry:      time.Unix(1000, 0),
			Created:     time.Unix(100, 0),
			Updated:     time.Unix(500, 0),
			DNSSEC:      true,
			Nameservers: []string{"ns1.example.com", "ns2.example.com"},
			Statuses:    []string{"clientTransferProhibited"},
		}
		lines := collect("example.com", res, nil, 0.3)

		want := []string{
			`domain_probe_success{domain=example.com} 1`,
			`domain_registered{domain=example.com} 1`,
			`domain_lookup_source{domain=example.com,source=whois} 1`,
			`domain_dnssec_enabled{domain=example.com} 1`,
			`domain_expiry_timestamp{domain=example.com} 1000`,
			`domain_created_timestamp{domain=example.com} 100`,
			`domain_updated_timestamp{domain=example.com} 500`,
			`domain_nameserver_info{domain=example.com,nameserver=ns1.example.com} 1`,
			`domain_nameserver_info{domain=example.com,nameserver=ns2.example.com} 1`,
			`domain_status_info{domain=example.com,status=clientTransferProhibited} 1`,
		}
		for _, w := range want {
			assert.Contains(t, lines, w)
		}
	})

	t.Run("zero timestamps are omitted", func(t *testing.T) {
		res := &lookup.Result{Source: lookup.SourceRDAP, Registered: true}
		lines := collect("example.com", res, nil, 0.1)
		for _, l := range lines {
			assert.NotContains(t, l, "domain_expiry_timestamp")
			assert.NotContains(t, l, "domain_created_timestamp")
			assert.NotContains(t, l, "domain_updated_timestamp")
		}
	})
}

func TestDuplicateMetrics(t *testing.T) {
	calls := 0
	c := NewCollector([]string{"example.com", "EXAMPLE.COM."}, time.Second, func(context.Context, string) (*lookup.Result, error) {
		calls++
		return &lookup.Result{Registered: true, Nameservers: []string{"ns.example.com", "NS.EXAMPLE.COM."}, Statuses: []string{"ok", " ok "}}, nil
	})
	r := prometheus.NewPedanticRegistry()
	require.NoError(t, r.Register(c))
	_, err := r.Gather()
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

func TestInvalidUpstreamLabelsDoNotPanic(t *testing.T) {
	lines := collect("example.com", &lookup.Result{
		Registered:  true,
		Nameservers: []string{"ns.example.com", "ns.\xff.com"},
		Statuses:    []string{"ok", "bad\xff"},
	}, nil, 0)
	assert.Contains(t, lines, "domain_nameserver_info{domain=example.com,nameserver=ns.example.com} 1")
	assert.Contains(t, lines, "domain_status_info{domain=example.com,status=ok} 1")
	for _, line := range lines {
		assert.NotContains(t, line, "\xff")
	}
}

func TestNilResult(t *testing.T) {
	assert.Contains(t, collect("example.com", nil, nil, 0), "domain_probe_success{domain=example.com} 0")
}
