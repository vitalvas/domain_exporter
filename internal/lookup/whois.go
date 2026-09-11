package lookup

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// ianaWhoisServer and whoisPort are vars (not consts) so tests can point the
// referral and all queries at a local fake WHOIS server.
var (
	ianaWhoisServer = "whois.iana.org"
	whoisPort       = "43"
)

// whoisDateFormats covers expiry/created/updated layouts across registries.
// Order matters: first match wins, so unambiguous layouts (RFC3339, ISO) come
// before day-first ones. Only day-first day/month layouts are included (never
// month-first), matching registry convention, so ambiguous strings like
// 02/01/2006 are not silently misparsed.
var whoisDateFormats = []string{
	time.RFC3339,
	time.RFC3339Nano,
	"2006-01-02T15:04:05-0700",
	"2006-01-02T15:04:05Z",
	"2006-01-02T15:04:05.0Z",
	"2006-01-02 15:04:05-07",
	"2006-01-02 15:04:05",
	"2006.01.02 15:04:05",
	"2006/01/02",
	"2006.01.02",
	"2006-01-02",
	"20060102150405",
	"20060102",
	"02-Jan-2006 15:04:05 UTC",
	"02-Jan-2006 15:04:05",
	"02-Jan-2006",
	"02-January-2006",
	"02 Jan 2006",
	"January  2 2006",
	"02.01.2006 15:04:05",
	"02.01.2006",
	"02/01/2006 15:04:05",
	"02/01/2006",
	"02-01-2006",
	"2.1.2006 15:04:05",
}

// Field label -> which Result date it fills. Lowercased for matching.
var whoisDateLabels = map[string]string{
	"registry expiry date":  "expiry",
	"registrar expiry date": "expiry",
	"expiry date":           "expiry",
	"expiration date":       "expiry",
	"paid-till":             "expiry",
	"creation date":         "created",
	"created":               "created",
	"registered on":         "created",
	"updated date":          "updated",
	"last updated":          "updated",
}

func whoisLookup(ctx context.Context, domain string) (*Result, error) {
	server, err := ianaReferral(ctx, domain)
	if err != nil {
		return nil, err
	}

	raw, err := whoisQuery(ctx, server, domain)
	if err != nil {
		return nil, err
	}

	if isNoMatch(raw) {
		return &Result{Source: SourceWHOIS, Registered: false}, ErrNotRegistered
	}

	res := parseWhois(raw)
	if err := checkWhoisDomain(raw, domain); err != nil {
		return nil, err
	}
	if findField(raw, "domain name") == "" && findField(raw, "domain") == "" &&
		res.Created.IsZero() && res.Expiry.IsZero() && len(res.Nameservers) == 0 {
		return nil, fmt.Errorf("whois: response contains no registration record")
	}
	res.Source = SourceWHOIS
	res.Registered = true

	// Follow registrar referral only when the registry response lacked expiry.
	if res.Expiry.IsZero() {
		if ref := findField(raw, "registrar whois server"); ref != "" && ref != server {
			if raw2, err := whoisQuery(ctx, ref, domain); err == nil && checkWhoisDomain(raw2, domain) == nil && !isNoMatch(raw2) {
				merge(res, parseWhois(raw2))
			}
		}
	}

	return res, nil
}

func ianaReferral(ctx context.Context, domain string) (string, error) {
	raw, err := whoisQuery(ctx, ianaWhoisServer, domain)
	if err != nil {
		return "", err
	}
	if ref := findField(raw, "whois"); ref != "" {
		return ref, nil
	}
	return "", fmt.Errorf("whois: no IANA referral for %q", domain)
}

func whoisQuery(ctx context.Context, server, domain string) (raw string, err error) {
	defer func() {
		if ctx.Err() != nil {
			raw, err = "", ctx.Err()
		}
	}()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, whoisPort))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := fmt.Fprintf(conn, "%s\r\n", domain); err != nil {
		return "", err
	}

	body, err := io.ReadAll(io.LimitReader(conn, maxResponseBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxResponseBytes {
		return "", fmt.Errorf("whois: response too large")
	}
	return string(body), nil
}

// A response naming a different domain must not populate this domain's metrics.
func checkWhoisDomain(raw, domain string) error {
	for _, key := range []string{"domain name", "domain"} {
		if name := findField(raw, key); name != "" {
			normalized, err := NormalizeDomain(name)
			if err != nil || normalized != domain {
				return fmt.Errorf("whois: response domain %q does not match %q", name, domain)
			}
		}
	}
	return nil
}

func parseWhois(raw string) *Result {
	res := &Result{}
	seenNS := map[string]bool{}

	for _, line := range strings.Split(raw, "\n") {
		key, val, ok := splitField(line)
		if !ok {
			continue
		}

		switch key {
		case "name server", "nserver":
			ns := strings.ToLower(strings.Fields(val)[0])
			if ns != "" && !seenNS[ns] {
				seenNS[ns] = true
				res.Nameservers = append(res.Nameservers, ns)
			}
		case "domain status", "status":
			if s := strings.Fields(val)[0]; s != "" {
				res.Statuses = append(res.Statuses, s)
			}
		case "dnssec":
			res.DNSSEC = isSigned(val)
			res.dnssecKnown = true
		}

		if which, ok := whoisDateLabels[key]; ok {
			if t, ok := parseWhoisDate(val); ok {
				switch which {
				case "expiry":
					res.Expiry = t
				case "created":
					res.Created = t
				case "updated":
					res.Updated = t
				}
			}
		}
	}
	return res
}

// merge fills zero-value fields of dst from a registrar-referral response.
func merge(dst, src *Result) {
	if !dst.dnssecKnown && src.dnssecKnown {
		dst.DNSSEC = src.DNSSEC
		dst.dnssecKnown = true
	}
	if dst.Expiry.IsZero() {
		dst.Expiry = src.Expiry
	}
	if dst.Created.IsZero() {
		dst.Created = src.Created
	}
	if dst.Updated.IsZero() {
		dst.Updated = src.Updated
	}
	if len(dst.Nameservers) == 0 {
		dst.Nameservers = src.Nameservers
	}
	if len(dst.Statuses) == 0 {
		dst.Statuses = src.Statuses
	}
}

func splitField(line string) (key, val string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i < 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(line[:i]))
	val = strings.TrimSpace(line[i+1:])
	if key == "" || val == "" {
		return "", "", false
	}
	return key, val, true
}

func findField(raw, key string) string {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := splitField(line)
		if ok && k == key {
			return v
		}
	}
	return ""
}

func parseWhoisDate(val string) (time.Time, bool) {
	for _, f := range whoisDateFormats {
		if t, err := time.Parse(f, val); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func isSigned(val string) bool {
	v := strings.ToLower(val)
	return strings.HasPrefix(v, "signed") || v == "yes" || v == "active"
}

func isNoMatch(raw string) bool {
	for _, line := range strings.Split(strings.ToLower(raw), "\n") {
		line = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "%"))
		if key, value, ok := splitField(line); ok && key == "status" && (value == "available" || value == "free") {
			return true
		}
		for _, m := range []string{"no match", "not found", "no data found", "no entries found"} {
			if line == m || strings.HasPrefix(line, fmt.Sprintf("%s ", m)) || strings.HasPrefix(line, fmt.Sprintf("%s:", m)) || line == fmt.Sprintf("%s.", m) {
				return true
			}
		}
	}
	return false
}
