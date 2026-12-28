package exporter

import (
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"go.vitalvas.com/domain_exporter/internal/config"
	"go.vitalvas.com/domain_exporter/internal/lookup"
	"go.vitalvas.com/domain_exporter/internal/mcpserver"
	"go.vitalvas.com/gokit/prometheus"
)

// Serve builds the handler from cfg and blocks serving HTTP until the server
// stops.
func Serve(cfg *config.Config, version string) error {
	slog.Info("starting domain_exporter",
		"version", version,
		"listen_addr", cfg.ListenAddr,
		"domains", len(cfg.Domains),
		"timeout", cfg.Timeout,
		"cache_ttl", cfg.CacheTTL,
	)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           Handler(cfg.Domains, cfg.Timeout, cfg.CacheTTL, version),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv.ListenAndServe()
}

// Handler wires the static /metrics endpoint (configured domain list), the
// blackbox-style /probe?target= endpoint and the /mcp endpoint onto a stdlib
// mux. A single cache is shared across all of them so repeated scrapes and tool
// calls reuse lookup results.
func Handler(domains []string, timeout, cacheTTL time.Duration, version string) http.Handler {
	lookupFn := lookup.WithRegistrar(lookup.Cached(lookup.Lookup, cacheTTL), cacheTTL)
	mux := http.NewServeMux()

	if len(domains) > 0 {
		mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			serveMetrics(w, r, domains, timeout, lookupFn)
		})
	}

	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query["target"]) != 1 {
			http.Error(w, "provide exactly one target in a valid query string", http.StatusBadRequest)
			return
		}
		target, err := lookup.NormalizeDomain(query.Get("target"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		serveMetrics(w, r, []string{target}, timeout, lookupFn)
	})

	mux.Handle("/mcp", mcpserver.NewHandler(domains, timeout, lookupFn, version))

	return mux
}

func serveMetrics(w http.ResponseWriter, r *http.Request, domains []string, timeout time.Duration, fn lookup.Func) {
	reg := prometheus.NewRegistry()
	c := NewCollector(domains, timeout, fn)
	c.ctx = r.Context()
	if err := reg.Register(c); err != nil {
		slog.ErrorContext(r.Context(), "failed to register collector", "error", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	prometheus.HandlerFor(reg, prometheus.HandlerOpts{}).ServeHTTP(w, r)
}
