package config

import (
	"fmt"
	"os"
	"time"

	"github.com/vitalvas/domain_exporter/internal/lookup"
	"github.com/vitalvas/gokit/xconfig"
)

type Config struct {
	ListenAddr string        `yaml:"listen_addr" default:":9222"`
	Timeout    time.Duration `yaml:"timeout" default:"10s"`
	CacheTTL   time.Duration `yaml:"cache_ttl" default:"1h"`
	Domains    []string      `yaml:"domains"`
}

// Load reads configuration from the given file (if non-empty) plus the
// DOMAIN_EXPORTER_* environment variables. Environment variables win.
func Load(file string) (*Config, error) {
	cfg := &Config{}

	opts := []xconfig.Option{xconfig.WithEnv("DOMAIN_EXPORTER"), xconfig.WithStrict(true)}
	if file != "" {
		if _, err := os.Stat(file); err != nil {
			return nil, fmt.Errorf("config file: %w", err)
		}
		opts = append(opts, xconfig.WithFiles(file))
	}

	if err := xconfig.Load(cfg, opts...); err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		return nil, fmt.Errorf("timeout must be positive")
	}
	seen := make(map[string]bool)
	domains := make([]string, 0, len(cfg.Domains))
	for _, domain := range cfg.Domains {
		domain, err := lookup.NormalizeDomain(domain)
		if err != nil {
			return nil, err
		}
		if !seen[domain] {
			domains = append(domains, domain)
			seen[domain] = true
		}
	}
	cfg.Domains = domains

	return cfg, nil
}
