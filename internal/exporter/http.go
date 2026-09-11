package exporter

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/vitalvas/domain_exporter/internal/config"
	"github.com/vitalvas/domain_exporter/internal/lookup"
)

// Serve builds the handler from cfg and blocks serving HTTP until the server
// stops.
func Serve(cfg *config.Config) error {
	slog.Info("starting domain_exporter",
		"listen_addr", cfg.ListenAddr,
		"domains", len(cfg.Domains),
		"timeout", cfg.Timeout,
		"cache_ttl", cfg.CacheTTL,
	)

	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: Handler(cfg.Domains, cfg.Timeout, cfg.CacheTTL),
	}
	return srv.ListenAndServe()
}

// Handler wires the static /metrics endpoint (configured domain list) and the
// blackbox-style /probe?target= endpoint onto a stdlib mux. A single cache is
// shared across both endpoints so repeated scrapes reuse lookup results.
func Handler(domains []string, timeout, cacheTTL time.Duration) http.Handler {
	cache := lookup.NewCache(lookup.Lookup, cacheTTL)
	mux := http.NewServeMux()

	if len(domains) > 0 {
		reg := prometheus.NewRegistry()
		reg.MustRegister(NewCollector(domains, timeout, cache.Get))
		mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	}

	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		if target == "" {
			http.Error(w, "missing target parameter", http.StatusBadRequest)
			return
		}
		reg := prometheus.NewRegistry()
		reg.MustRegister(NewCollector([]string{target}, timeout, cache.Get))
		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, r)
	})

	return mux
}
