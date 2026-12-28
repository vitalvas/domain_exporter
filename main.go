package main

import (
	"log/slog"
	"os"

	"go.vitalvas.com/domain_exporter/internal/config"
	"go.vitalvas.com/domain_exporter/internal/exporter"
	"go.vitalvas.com/gokit/xflags"
)

var version = "dev"

func main() {
	var configFile string

	parser := xflags.New("domain_exporter")
	parser.SetVersion(version)
	if err := parser.StringVar(&configFile, "config", "", "", "path to config file"); err != nil {
		slog.Error("failed to define flags", "err", err)
		os.Exit(1)
	}
	if err := parser.Parse(); err != nil {
		slog.Error("failed to parse flags", "err", err)
		os.Exit(1)
	}
	if parser.Handled() {
		return
	}

	cfg, err := config.Load(configFile)
	if err != nil {
		slog.Error("failed to load config", "err", err)
		os.Exit(1)
	}

	if err := exporter.Serve(cfg, version); err != nil {
		slog.Error("exporter stopped", "err", err)
		os.Exit(1)
	}
}
