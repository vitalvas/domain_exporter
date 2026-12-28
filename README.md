# domain_exporter

Prometheus exporter for domain registration data. It resolves a domain via
RDAP (preferred) and falls back to WHOIS, exposing expiry, DNSSEC, nameservers,
and EPP status codes as metrics. The registry's and the registrar's records are
reported separately, so you can see when they disagree.

## Usage

```sh
domain_exporter --config config.yaml
```

Two scrape modes are served:

- `/metrics` — probes the domains listed in the config file.
- `/probe?target=example.com` — blackbox-style, one domain per request.

The same data is available to AI clients on `/mcp`, see [MCP](#mcp).

## Configuration

Config is read from the `--config` file (YAML) and `DOMAIN_EXPORTER_*`
environment variables; environment variables take precedence.
An explicitly supplied config file must exist. Unknown configuration keys
are rejected to catch misspellings at startup.

| Key           | Env                            | Default | Description                                    |
| ------------- | ------------------------------ | ------- | ---------------------------------------------- |
| `listen_addr` | `DOMAIN_EXPORTER_LISTEN_ADDR`  | `:9222` | HTTP listen address.                           |
| `timeout`     | `DOMAIN_EXPORTER_TIMEOUT`      | `10s`   | Per-lookup timeout.                            |
| `cache_ttl`   | `DOMAIN_EXPORTER_CACHE_TTL`    | `6h`    | Result cache TTL; `0` disables caching.        |
| `domains`     | `DOMAIN_EXPORTER_DOMAINS`      | —       | Domains probed on `/metrics`.                  |

```yaml
listen_addr: ":9222"
timeout: 10s
cache_ttl: 6h
domains:
  - example.com
  - example.org
```

Lookups are cached per domain for `cache_ttl` so frequent scrapes do not hammer
WHOIS/RDAP servers. Failed lookups are cached for 5 minutes, or for `cache_ttl` if
that is shorter. Concurrent lookups for the same domain share one upstream request.
Canceled and timed-out lookups are not cached. Requests waiting for an existing
lookup respect their own cancellation and timeout.

Timeout must be positive. Targets must be DNS hostnames, without a scheme,
port, or path; use punycode for internationalized names. Domain names are
lowercased and a trailing dot is removed. Duplicate configured domains are
probed once. Invalid `/probe` targets return HTTP 400.

## Lookup sources

RDAP queries go directly to the registry's own server, found through the
[IANA bootstrap list](https://data.iana.org/rdap/dns.json). The list is kept in
memory and refreshed every 7 days; if a refresh fails, the previous copy stays
in use. WHOIS is used when the TLD has no RDAP server or the RDAP query fails.
When both fail, the error reports both causes.

The registrar's record is fetched from the RDAP server the registry links to. If
there is no link, as in WHOIS responses, the server is found by the registrar's
ID in the [IANA registrar list](https://www.iana.org/assignments/registrar-ids/registrar-ids.xhtml),
which is cached like the bootstrap list. The registrar's WHOIS server is used
only when RDAP fails and the registry names one, because some registrars have
shut WHOIS down. This step is limited to 5 seconds. A failure does not fail the
domain and is cached like any failed lookup, timeouts included. Domains whose
registry gives no registrar link, ID, or WHOIS server have registry data only.

Statuses are EPP codes such as `clientTransferProhibited` for both sources. Some
registrars leave out the `client` prefix, for example `transferProhibited`. It is
added to the registrar's record so that it can be compared with the registry's.

DNSSEC DS records and public keys are what the registry publishes, not what the
domain's nameservers serve. Most registries publish only DS records. Public keys
come from RDAP only. Algorithms and digest types are IANA numbers, for example
algorithm 13 is ECDSA P-256 with SHA-256.

## Metrics

| Metric                          | Labels               | Description                                       |
| ------------------------------- | -------------------- | ------------------------------------------------- |
| `domain_registered`             | `domain`             | 1 if the domain has a registration record, else 0.|
| `domain_expiry_timestamp`       | `domain`             | Unix timestamp of expiry.                         |
| `domain_created_timestamp`      | `domain`             | Unix timestamp of creation.                       |
| `domain_updated_timestamp`      | `domain`             | Unix timestamp of last update.                    |
| `domain_dnssec_enabled`         | `domain`             | 1 if DNSSEC is signed, else 0.                    |
| `domain_dnssec_ds_info`         | `domain`, `key_tag`, `algorithm`, `digest_type`, `digest` | One series per DS record (value always 1). |
| `domain_dnssec_key_info`        | `domain`, `flags`, `protocol`, `algorithm`, `public_key` | One series per public key (value always 1). |
| `domain_nameserver_info`        | `domain`, `nameserver` | One series per nameserver (value always 1).     |
| `domain_status_info`            | `domain`, `status`   | One series per EPP status code (value always 1).  |
| `domain_probe_success`          | `domain`             | 1 if the lookup succeeded, else 0.                |
| `domain_probe_duration_seconds` | `domain`             | Lookup duration in seconds.                       |
| `domain_lookup_source`          | `domain`, `source`   | Source that produced the data (`rdap` or `whois`).|

The metrics above describe the registry's record. The registrar's own record has
separate metrics, because the two can be out of sync:

| Metric                              | Labels                           | Description                                            |
| ----------------------------------- | -------------------------------- | ------------------------------------------------------ |
| `domain_registrar_info`             | `domain`, `registrar`, `iana_id` | Registrar according to the registry (value always 1).  |
| `domain_registrar_probe_success`    | `domain`                         | 1 if the registrar lookup succeeded, else 0.           |
| `domain_registrar_expiry_timestamp` | `domain`                         | Unix timestamp of expiry.                              |
| `domain_registrar_dnssec_ds_info`   | `domain`, `key_tag`, `algorithm`, `digest_type`, `digest` | One series per DS record.     |
| `domain_registrar_nameserver_info`  | `domain`, `nameserver`           | One series per nameserver.                             |
| `domain_registrar_status_info`      | `domain`, `status`               | One series per EPP status code.                        |

When the registrar lookup fails, only `domain_registrar_info` and
`domain_registrar_probe_success` are present. If the registry gives no registrar
link, ID, or WHOIS server, `domain_registrar_probe_success` is absent too.

### Find mismatches

Expiry dates more than a day apart:

```promql
abs(domain_expiry_timestamp - domain_registrar_expiry_timestamp) > 86400
```

Keep the one-day margin: some registrars report a time a few hours off the
registry's for the same expiry.

Client locks set at the registry but missing from the registrar's record:

```promql
domain_status_info{status=~"client.*"}
  unless on (domain, status) domain_registrar_status_info
  and on (domain) domain_registrar_probe_success == 1
```

Nameservers set at the registry but missing from the registrar's record:

```promql
domain_nameserver_info
  unless on (domain, nameserver) domain_registrar_nameserver_info
  and on (domain) domain_registrar_probe_success == 1
```

The last condition skips domains whose registrar lookup failed. The two records
are cached independently, so a real change can look like a mismatch for up to
`cache_ttl`.

### Missing values

Timestamp metrics are omitted when the underlying field is absent from the
response. Days-until-expiry is derivable in a query:
`(domain_expiry_timestamp - time()) / 86400`.

## MCP

`/mcp` is a Model Context Protocol server over streamable HTTP, for example
`http://exporter-host:9222/mcp`. It is stateless, needs no configuration, and
shares the lookup cache with the metrics endpoints.

| Tool            | Input    | Result                                              |
| --------------- | -------- | --------------------------------------------------- |
| `domain_lookup` | `domain` | One domain record.                                  |
| `domain_list`   | none     | `domains`: a record per configured domain, in order.|

A record contains `domain`, `registered`, `source`, `created`, `updated`,
`expiry`, `dnssec`, `dnssec_ds`, `dnssec_keys`, `nameservers`, `statuses`, and `registrar`.
Dates use RFC 3339. Fields absent from the registry response are omitted, and an
unregistered domain has only `domain`, `registered`, and `source`.

The `registrar` section has `name` and `iana_id` from the registry, and `source`,
`expiry`, `updated`, `dnssec_ds`, `nameservers`, and `statuses` from the
registrar, or `error` if the registrar lookup failed.

An invalid domain or a failed lookup makes `domain_lookup` return a tool error.
In `domain_list` a failed domain has only `domain` and `error`, and the other
records are still returned. `domain_list` runs up to five lookups at once, each
limited by `timeout`.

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
