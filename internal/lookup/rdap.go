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

// userAgent identifies the exporter to RDAP servers; the default Go UA is
// often rate-limited or blocked.
const userAgent = "Mozilla/5.0 (compatible; domain_exporter/1.0; +https://github.com/vitalvas/domain_exporter)"

const maxResponseBytes = 2 * 1024 * 1024

// rdapError is the RFC 9083 error object.
type rdapError struct {
	Code int `json:"errorCode"`
}

// rdapResponse follows RFC 9083.
type rdapResponse struct {
	ObjectClassName string          `json:"objectClassName"`
	LDHName         string          `json:"ldhName"`
	Entities        json.RawMessage `json:"entities"`
	Links           json.RawMessage `json:"links"`
	Events          []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	Status    []string `json:"status"`
	SecureDNS struct {
		DelegationSigned bool            `json:"delegationSigned"`
		DSData           json.RawMessage `json:"dsData"`
		KeyData          json.RawMessage `json:"keyData"`
	} `json:"secureDNS"`
}

// eppStatus maps an RDAP status to its EPP code (RFC 8056), the form WHOIS
// uses, so a domain keeps the same labels whichever source answers.
func eppStatus(status string) string {
	switch strings.ToLower(status) {
	case "active":
		return "ok"
	case "associated":
		return "linked"
	}

	words := strings.Fields(status)
	if len(words) < 2 {
		return status
	}
	for i, word := range words {
		word = strings.ToLower(word)
		if i > 0 {
			word = fmt.Sprintf("%s%s", strings.ToUpper(word[:1]), word[1:])
		}
		words[i] = word
	}
	return strings.Join(words, "")
}

func rdapLookup(ctx context.Context, domain string) (*Result, error) {
	base, err := rdapBootstrap.baseURL(ctx, domain)
	if err != nil {
		return nil, err
	}
	return rdapLookupAt(ctx, fmt.Sprintf("%s/domain/", strings.TrimSuffix(base, "/")), domain)
}

func rdapGet(ctx context.Context, target string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/rdap+json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, nil, fmt.Errorf("read: %w", err)
	}
	if len(body) > maxResponseBytes {
		return 0, nil, fmt.Errorf("response too large")
	}
	return resp.StatusCode, body, nil
}

func rdapLookupAt(ctx context.Context, baseURL, domain string) (*Result, error) {
	return rdapQuery(ctx, fmt.Sprintf("%s%s", baseURL, url.PathEscape(domain)), domain)
}

func rdapQuery(ctx context.Context, target, domain string) (*Result, error) {
	status, body, err := rdapGet(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("rdap: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return nil, fmt.Errorf("rdap: unexpected status %d", status)
	}

	if status == http.StatusNotFound {
		// Only an RDAP error object proves the registry has no such domain; any
		// other 404 may come from a proxy or a moved endpoint, so try WHOIS.
		var e rdapError
		if err := json.Unmarshal(body, &e); err != nil {
			return nil, fmt.Errorf("rdap: invalid error response: %w", err)
		}
		if e.Code != http.StatusNotFound {
			return nil, fmt.Errorf("rdap: missing or inconsistent error code")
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
	}

	res.setRegistrar(raw.Entities, raw.Links)

	for _, status := range raw.Status {
		res.Statuses = append(res.Statuses, eppStatus(status))
	}

	for _, ds := range decodeEach[DSRecord](raw.SecureDNS.DSData) {
		res.DSRecords = appendDS(res.DSRecords, ds)
	}
	for _, key := range decodeEach[KeyRecord](raw.SecureDNS.KeyData) {
		res.KeyRecords = appendKey(res.KeyRecords, key)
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
		case "registrar expiration":
			res.registrarExpiry = t
		}
	}

	return res, nil
}
