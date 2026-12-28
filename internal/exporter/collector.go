package exporter

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"go.vitalvas.com/domain_exporter/internal/lookup"
	"go.vitalvas.com/gokit/prometheus"
)

var (
	descRegistered = prometheus.NewDesc("domain_registered", "1 if the domain has a registration record, 0 if available.", []string{"domain"}, nil)
	descExpiry     = prometheus.NewDesc("domain_expiry_timestamp", "Unix timestamp of domain expiry.", []string{"domain"}, nil)
	descCreated    = prometheus.NewDesc("domain_created_timestamp", "Unix timestamp of domain creation.", []string{"domain"}, nil)
	descUpdated    = prometheus.NewDesc("domain_updated_timestamp", "Unix timestamp of last domain update.", []string{"domain"}, nil)
	descDNSSEC     = prometheus.NewDesc("domain_dnssec_enabled", "1 if DNSSEC is signed, 0 otherwise.", []string{"domain"}, nil)
	descNS         = prometheus.NewDesc("domain_nameserver_info", "Nameserver of the domain (value always 1).", []string{"domain", "nameserver"}, nil)
	descStatus     = prometheus.NewDesc("domain_status_info", "EPP status code of the domain (value always 1).", []string{"domain", "status"}, nil)
	descSuccess    = prometheus.NewDesc("domain_probe_success", "1 if the lookup succeeded, 0 otherwise.", []string{"domain"}, nil)
	descDuration   = prometheus.NewDesc("domain_probe_duration_seconds", "Duration of the domain lookup in seconds.", []string{"domain"}, nil)
	descSource     = prometheus.NewDesc("domain_lookup_source", "Lookup source that produced the data (value always 1).", []string{"domain", "source"}, nil)
)

type Collector struct {
	domains  []string
	timeout  time.Duration
	lookupFn lookup.Func
	ctx      context.Context
}

// NewCollector builds a collector that resolves domains via lookupFn (typically
// a shared *lookup.Cache so scrapes reuse results instead of re-querying).
func NewCollector(domains []string, timeout time.Duration, lookupFn lookup.Func) *Collector {
	unique := make([]string, 0, len(domains))
	seen := make(map[string]bool)
	for _, domain := range domains {
		if normalized, err := lookup.NormalizeDomain(domain); err == nil {
			domain = normalized
		}
		if !seen[domain] {
			unique = append(unique, domain)
			seen[domain] = true
		}
	}
	return &Collector{domains: unique, timeout: timeout, lookupFn: lookupFn, ctx: context.Background()}
}

func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descRegistered
	ch <- descExpiry
	ch <- descCreated
	ch <- descUpdated
	ch <- descDNSSEC
	ch <- descNS
	ch <- descStatus
	ch <- descSuccess
	ch <- descDuration
	ch <- descSource
}

func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	for _, d := range c.domains {
		ctx, cancel := context.WithTimeout(c.ctx, c.timeout)
		start := time.Now()
		res, err := c.lookupFn(ctx, d)
		emit(ch, d, res, err, time.Since(start).Seconds())
		cancel()
	}
}

func emit(ch chan<- prometheus.Metric, domain string, res *lookup.Result, err error, dur float64) {
	sendGauge(ch, descDuration, dur, domain)

	if res == nil || err != nil && !errors.Is(err, lookup.ErrNotRegistered) {
		sendGauge(ch, descSuccess, 0, domain)
		return
	}
	sendGauge(ch, descSuccess, 1, domain)
	sendGauge(ch, descRegistered, boolVal(res.Registered), domain)
	sendGauge(ch, descSource, 1, domain, string(res.Source))

	if !res.Registered {
		return
	}

	sendGauge(ch, descDNSSEC, boolVal(res.DNSSEC), domain)
	emitTime(ch, descExpiry, res.Expiry, domain)
	emitTime(ch, descCreated, res.Created, domain)
	emitTime(ch, descUpdated, res.Updated, domain)

	seenNS := make(map[string]bool)
	for _, ns := range res.Nameservers {
		if !utf8.ValidString(ns) {
			continue
		}
		ns = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ns)), ".")
		if ns == "" || seenNS[ns] {
			continue
		}
		seenNS[ns] = true
		sendGauge(ch, descNS, 1, domain, ns)
	}
	seenStatus := make(map[string]bool)
	for _, s := range res.Statuses {
		s = strings.TrimSpace(s)
		if s == "" || !utf8.ValidString(s) || seenStatus[s] {
			continue
		}
		seenStatus[s] = true
		sendGauge(ch, descStatus, 1, domain, s)
	}
}

func emitTime(ch chan<- prometheus.Metric, desc *prometheus.Desc, t time.Time, domain string) {
	if t.IsZero() {
		return
	}
	sendGauge(ch, desc, float64(t.Unix()), domain)
}

func sendGauge(ch chan<- prometheus.Metric, desc *prometheus.Desc, value float64, labelValues ...string) {
	metric, err := prometheus.NewConstMetric(desc, prometheus.GaugeValue, value, labelValues...)
	if err != nil {
		slog.Error("failed to build metric", "error", err)
		return
	}
	ch <- metric
}

func boolVal(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
