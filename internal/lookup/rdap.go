package lookup

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// rdapBaseURL is a var so tests can redirect RDAP lookups to a local server.
var rdapBaseURL = "https://rdap.org/domain/"

// userAgent identifies the exporter to RDAP servers; the default Go UA is
// often rate-limited or blocked.
const userAgent = "Mozilla/5.0 (compatible; domain_exporter/1.0; +https://github.com/vitalvas/domain_exporter)"

const maxResponseBytes = 2 * 1024 * 1024

// rdapError is the RFC 9083 error object. rdap.org uses this title when the
// TLD has no RDAP service, which is not the same as a missing domain.
type rdapError struct {
	Code  int    `json:"errorCode"`
	Title string `json:"title"`
}

func (e rdapError) noService() bool {
	return strings.Contains(strings.ToLower(e.Title), "no rdap service")
}

// rdapResponse follows RFC 9083.
type rdapResponse struct {
	ObjectClassName string `json:"objectClassName"`
	LDHName         string `json:"ldhName"`
	Events          []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Status    []string `json:"status"`
	SecureDNS struct {
		DelegationSigned bool `json:"delegationSigned"`
	} `json:"secureDNS"`
}

func rdapLookup(ctx context.Context, domain string) (*Result, error) {
	return rdapLookupAt(ctx, rdapBaseURL, domain)
}

func rdapLookupAt(ctx context.Context, baseURL, domain string) (*Result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+url.PathEscape(domain), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return nil, fmt.Errorf("rdap: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("rdap: read: %w", err)
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("rdap: response too large")
	}

	if resp.StatusCode == http.StatusNotFound {
		// rdap.org answers 404 for two different things: a domain that is not
		// registered (authoritative "available") and a TLD it has no RDAP
		// service for. Only the former is ErrNotRegistered; the latter must
		// fall through to WHOIS.
		var e rdapError
		if err := json.Unmarshal(body, &e); err != nil {
			return nil, fmt.Errorf("rdap: invalid error response: %w", err)
		}
		if e.Code != http.StatusNotFound {
			return nil, fmt.Errorf("rdap: missing or inconsistent error code")
		}
		if e.noService() {
			return nil, fmt.Errorf("rdap: no service for %q", domain)
		}
		return &Result{Source: SourceRDAP, Registered: false}, ErrNotRegistered
	}
	var raw rdapResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("rdap: decode: %w", err)
	}
	if raw.ObjectClassName != "domain" {
		return nil, fmt.Errorf("rdap: response is not a domain object")
	}
	name, err := NormalizeDomain(raw.LDHName)
	if err != nil || name != domain {
		return nil, fmt.Errorf("rdap: response domain %q does not match %q", raw.LDHName, domain)
	}

	res := &Result{
		Source:     SourceRDAP,
		Registered: true,
		DNSSEC:     raw.SecureDNS.DelegationSigned,
		Statuses:   raw.Status,
	}

	for _, ns := range raw.Nameservers {
		if ns.LDHName != "" {
			res.Nameservers = append(res.Nameservers, strings.ToLower(ns.LDHName))
		}
	}

	for _, ev := range raw.Events {
		t, err := time.Parse(time.RFC3339, ev.Date)
		if err != nil {
			continue
		}
		switch strings.ToLower(ev.Action) {
		case "registration":
			res.Created = t
		case "last changed":
			res.Updated = t
		case "expiration":
			res.Expiry = t
		}
	}

	return res, nil
}
