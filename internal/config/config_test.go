package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad(t *testing.T) {
	t.Run("defaults when no file or env", func(t *testing.T) {
		cfg, err := Load("")
		require.NoError(t, err)
		assert.Equal(t, ":9222", cfg.ListenAddr)
		assert.Equal(t, 10*time.Second, cfg.Timeout)
		assert.Equal(t, time.Hour, cfg.CacheTTL)
		assert.Empty(t, cfg.Domains)
	})

	t.Run("reads from file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte("listen_addr: \":8080\"\ndomains:\n  - example.com\n  - example.org\n"), 0o600))

		cfg, err := Load(path)
		require.NoError(t, err)
		assert.Equal(t, ":8080", cfg.ListenAddr)
		assert.Equal(t, []string{"example.com", "example.org"}, cfg.Domains)
	})

	t.Run("env overrides file", func(t *testing.T) {
		t.Setenv("DOMAIN_EXPORTER_LISTEN_ADDR", ":7000") // prefix + yaml tag name

		dir := t.TempDir()
		path := filepath.Join(dir, "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte("listen_addr: \":8080\"\n"), 0o600))

		cfg, err := Load(path)
		require.NoError(t, err)
		assert.Equal(t, ":7000", cfg.ListenAddr)
	})
}
