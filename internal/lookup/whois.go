package lookup

import (
	"bufio"
	"context"
	"fmt"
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
	res.Source = SourceWHOIS
	res.Registered = true

	// Follow registrar referral only when the registry response lacked expiry.
	if res.Expiry.IsZero() {
		if ref := findField(raw, "registrar whois server"); ref != "" && ref != server {
			if raw2, err := whoisQuery(ctx, ref, domain); err == nil {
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

func whoisQuery(ctx context.Context, server, domain string) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(server, whoisPort))
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	if _, err := fmt.Fprintf(conn, "%s\r\n", domain); err != nil {
		return "", err
	}

	var b strings.Builder
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		b.WriteString(sc.Text())
		b.WriteByte('\n')
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return b.String(), nil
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
	l := strings.ToLower(raw)
	for _, m := range []string{"no match", "not found", "no data found", "no entries found", "status: available", "status: free"} {
		if strings.Contains(l, m) {
			return true
		}
	}
	return false
}
