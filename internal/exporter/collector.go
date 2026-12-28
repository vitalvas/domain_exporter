package exporter

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"go.vitalvas.com/domain_exporter/internal/lookup"
	"go.vitalvas.com/gokit/prometheus"
)

var (
	descRegistered = prometheus.NewDesc("domain_registered", "1 if the domain has a registration record, 0 if available.", []string{"domain"}, nil)
	descExpiry     = prometheus.NewDesc("domain_expiry_timestamp", "Unix timestamp of domain expiry.", []string{"domain"}, nil)
	descCreated    = prometheus.NewDesc("domain_created_timestamp", "Unix timestamp of domain creation.", []string{"domain"}, nil)
	descUpdated    = prometheus.NewDesc("domain_updated_timestamp", "Unix timestamp of last domain update.", []string{"domain"}, nil)
	descDNSSEC     = prometheus.NewDesc("domain_dnssec_enabled", "1 if DNSSEC is signed, 0 otherwise.", []string{"domain"}, nil)
	descDS         = prometheus.NewDesc("domain_dnssec_ds_info", "DNSSEC DS record at the registry (value always 1).", []string{"domain", "key_tag", "algorithm", "digest_type", "digest"}, nil)
	descKey        = prometheus.NewDesc("domain_dnssec_key_info", "DNSSEC public key at the registry (value always 1).", []string{"domain", "flags", "protocol", "algorithm", "public_key"}, nil)
	descNS         = prometheus.NewDesc("domain_nameserver_info", "Nameserver of the domain (value always 1).", []string{"domain", "nameserver"}, nil)
	descStatus     = prometheus.NewDesc("domain_status_info", "EPP status code of the domain (value always 1).", []string{"domain", "status"}, nil)
	descSuccess    = prometheus.NewDesc("domain_probe_success", "1 if the lookup succeeded, 0 otherwise.", []string{"domain"}, nil)
	descDuration   = prometheus.NewDesc("domain_probe_duration_seconds", "Duration of the domain lookup in seconds.", []string{"domain"}, nil)
	descSource     = prometheus.NewDesc("domain_lookup_source", "Lookup source that produced the data (value always 1).", []string{"domain", "source"}, nil)

	descRegistrar        = prometheus.NewDesc("domain_registrar_info", "Registrar of the domain according to the registry (value always 1).", []string{"domain", "registrar", "iana_id"}, nil)
	descRegistrarSuccess = prometheus.NewDesc("domain_registrar_probe_success", "1 if the registrar lookup succeeded, 0 otherwise.", []string{"domain"}, nil)
	descRegistrarExpiry  = prometheus.NewDesc("domain_registrar_expiry_timestamp", "Unix timestamp of domain expiry at the registrar.", []string{"domain"}, nil)
	descRegistrarDS      = prometheus.NewDesc("domain_registrar_dnssec_ds_info", "DNSSEC DS record at the registrar (value always 1).", []string{"domain", "key_tag", "algorithm", "digest_type", "digest"}, nil)
	descRegistrarNS      = prometheus.NewDesc("domain_registrar_nameserver_info", "Nameserver of the domain at the registrar (value always 1).", []string{"domain", "nameserver"}, nil)
	descRegistrarStatus  = prometheus.NewDesc("domain_registrar_status_info", "EPP status code of the domain at the registrar (value always 1).", []string{"domain", "status"}, nil)
)

type Collector struct {
	domains  []string
	timeout  time.Duration
	lookupFn lookup.Func
	ctx      context.Context
}

// NewCollector builds a collector that resolves domains via lookupFn (typically
// a shared lookup.Cached so scrapes reuse results instead of re-querying).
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
	ch <- descDS
	ch <- descKey
	ch <- descNS
	ch <- descStatus
	ch <- descSuccess
	ch <- descDuration
	ch <- descSource
	ch <- descRegistrar
	ch <- descRegistrarSuccess
	ch <- descRegistrarExpiry
	ch <- descRegistrarDS
	ch <- descRegistrarNS
	ch <- descRegistrarStatus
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

	for _, ds := range res.DSRecords {
		sendGauge(ch, descDS, 1, domain, formatUint(ds.KeyTag), formatUint(ds.Algorithm), formatUint(ds.DigestType), ds.Digest)
	}
	for _, key := range res.KeyRecords {
		sendGauge(ch, descKey, 1, domain, formatUint(key.Flags), formatUint(key.Protocol), formatUint(key.Algorithm), key.PublicKey)
	}
	for _, ns := range res.UniqueNameservers() {
		sendGauge(ch, descNS, 1, domain, ns)
	}
	for _, status := range res.UniqueStatuses() {
		sendGauge(ch, descStatus, 1, domain, status)
	}

	emitRegistrar(ch, domain, res)
}

func emitRegistrar(ch chan<- prometheus.Metric, domain string, res *lookup.Result) {
	if res.RegistrarName != "" || res.RegistrarID != "" {
		sendGauge(ch, descRegistrar, 1, domain, res.RegistrarName, res.RegistrarID)
	}
	if res.RegistrarErr != nil {
		sendGauge(ch, descRegistrarSuccess, 0, domain)
		return
	}
	if res.Registrar == nil {
		return
	}

	sendGauge(ch, descRegistrarSuccess, 1, domain)
	emitTime(ch, descRegistrarExpiry, res.Registrar.Expiry, domain)
	for _, ds := range res.Registrar.DSRecords {
		sendGauge(ch, descRegistrarDS, 1, domain, formatUint(ds.KeyTag), formatUint(ds.Algorithm), formatUint(ds.DigestType), ds.Digest)
	}
	for _, ns := range res.Registrar.UniqueNameservers() {
		sendGauge(ch, descRegistrarNS, 1, domain, ns)
	}
	for _, status := range res.Registrar.UniqueStatuses() {
		sendGauge(ch, descRegistrarStatus, 1, domain, status)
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

func formatUint[T uint8 | uint16](v T) string {
	return strconv.FormatUint(uint64(v), 10)
}

func boolVal(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
