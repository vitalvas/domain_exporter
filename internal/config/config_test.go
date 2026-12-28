package config

import (
	"fmt"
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
		assert.Equal(t, 6*time.Hour, cfg.CacheTTL)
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

func TestLoadValidation(t *testing.T) {
	for _, timeout := range []string{"0s", "-1s"} {
		t.Run(timeout, func(t *testing.T) {
			t.Setenv("DOMAIN_EXPORTER_TIMEOUT", timeout)
			_, err := Load("")
			require.Error(t, err)
		})
	}
	for _, tc := range []struct {
		domains string
		valid   bool
	}{
		{"  - EXAMPLE.COM.\n  - example.com\n", true},
		{"  - https://example.com\n", false},
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(fmt.Sprintf("domains:\n%s", tc.domains)), 0o600))
		cfg, err := Load(path)
		if tc.valid {
			require.NoError(t, err)
			assert.Equal(t, []string{"example.com"}, cfg.Domains)
		} else {
			require.Error(t, err)
		}
	}
}

func TestLoadRejectsMissingFileAndUnknownKeys(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	require.ErrorIs(t, err, os.ErrNotExist)
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("domain:\n  - example.com\n"), 0o600))
	_, err = Load(path)
	require.ErrorContains(t, err, "field domain not found")
}
