# domain_exporter

Prometheus exporter for domain registration data. It resolves a domain via
RDAP (preferred) and falls back to WHOIS, exposing expiry, DNSSEC, nameservers,
and EPP status codes as metrics.

## Usage

```sh
domain_exporter --config config.yaml
```

Two scrape modes are served:

- `/metrics` — probes the domains listed in the config file.
- `/probe?target=example.com` — blackbox-style, one domain per request.

## Configuration

Config is read from the `--config` file (YAML) and `DOMAIN_EXPORTER_*`
environment variables; environment variables take precedence.
An explicitly supplied config file must exist. Unknown configuration keys
are rejected to catch misspellings at startup.

| Key           | Env                            | Default | Description                                    |
| ------------- | ------------------------------ | ------- | ---------------------------------------------- |
| `listen_addr` | `DOMAIN_EXPORTER_LISTEN_ADDR`  | `:9222` | HTTP listen address.                           |
| `timeout`     | `DOMAIN_EXPORTER_TIMEOUT`      | `10s`   | Per-lookup timeout.                            |
| `cache_ttl`   | `DOMAIN_EXPORTER_CACHE_TTL`    | `1h`    | Result cache TTL; `0` disables caching.        |
| `domains`     | `DOMAIN_EXPORTER_DOMAINS`      | —       | Domains probed on `/metrics`.                  |

```yaml
listen_addr: ":9222"
timeout: 10s
cache_ttl: 1h
domains:
  - example.com
  - example.org
```

Lookups are cached per domain for `cache_ttl` so frequent scrapes do not hammer
WHOIS/RDAP servers. Both successful and failed lookups are cached, and
concurrent lookups for the same domain are collapsed into one upstream request.
Canceled and timed-out lookups are not cached. Requests waiting for an existing
lookup respect their own cancellation and timeout.

Timeout must be positive. Targets must be DNS hostnames, without a scheme,
port, or path; use punycode for internationalized names. Domain names are
lowercased and a trailing dot is removed. Duplicate configured domains are
probed once. Invalid `/probe` targets return HTTP 400.

## Metrics

| Metric                          | Labels               | Description                                       |
| ------------------------------- | -------------------- | ------------------------------------------------- |
| `domain_registered`             | `domain`             | 1 if the domain has a registration record, else 0.|
| `domain_expiry_timestamp`       | `domain`             | Unix timestamp of expiry.                         |
| `domain_created_timestamp`      | `domain`             | Unix timestamp of creation.                       |
| `domain_updated_timestamp`      | `domain`             | Unix timestamp of last update.                    |
| `domain_dnssec_enabled`         | `domain`             | 1 if DNSSEC is signed, else 0.                    |
| `domain_nameserver_info`        | `domain`, `nameserver` | One series per nameserver (value always 1).     |
| `domain_status_info`            | `domain`, `status`   | One series per EPP status code (value always 1).  |
| `domain_probe_success`          | `domain`             | 1 if the lookup succeeded, else 0.                |
| `domain_probe_duration_seconds` | `domain`             | Lookup duration in seconds.                       |
| `domain_lookup_source`          | `domain`, `source`   | Source that produced the data (`rdap` or `whois`).|

Timestamp metrics are omitted when the underlying field is absent from the
response. Days-until-expiry is derivable in a query:
`(domain_expiry_timestamp - time()) / 86400`.

## Prometheus scrape config

Static list via `/metrics`:

```yaml
scrape_configs:
  - job_name: domain
    static_configs:
      - targets: ["exporter-host:9222"]
```

Per-target via `/probe` (blackbox pattern):

```yaml
scrape_configs:
  - job_name: domain-probe
    metrics_path: /probe
    static_configs:
      - targets:
          - example.com
          - example.org
    relabel_configs:
      - source_labels: [__address__]
        target_label: __param_target
      - source_labels: [__param_target]
        target_label: instance
      - target_label: __address__
        replacement: exporter-host:9222
```
