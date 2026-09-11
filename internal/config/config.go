package config

import (
	"time"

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

	opts := []xconfig.Option{xconfig.WithEnv("DOMAIN_EXPORTER")}
	if file != "" {
		opts = append(opts, xconfig.WithFiles(file))
	}

	if err := xconfig.Load(cfg, opts...); err != nil {
		return nil, err
	}

	return cfg, nil
}
