package main

import (
	"flag"
	"log/slog"
	"os"

	"github.com/vitalvas/domain_exporter/internal/config"
	"github.com/vitalvas/domain_exporter/internal/exporter"
)

func main() {
	configFile := flag.String("config", "", "path to config file (YAML)")
	flag.Parse()

	cfg, err := config.Load(*configFile)
	if err != nil {
		slog.Error("failed to load config", "err", err)
		os.Exit(1)
	}

	if err := exporter.Serve(cfg); err != nil {
		slog.Error("exporter stopped", "err", err)
		os.Exit(1)
	}
}
