// Package lookup resolves domain registration data via RDAP (preferred) with
// a WHOIS fallback. All exposed metrics derive from a single Result.
package lookup

import (
	"context"
	"errors"
	"time"
)

type Source string

const (
	SourceRDAP  Source = "rdap"
	SourceWHOIS Source = "whois"
)

// ErrNotRegistered means the registry has no record for the domain (available).
// It is distinct from a transport/lookup failure.
var ErrNotRegistered = errors.New("domain not registered")

// Result is the parsed registration data for a domain. Zero time.Time values
// mean the field was absent from the response.
type Result struct {
	Source      Source
	Registered  bool
	Created     time.Time
	Updated     time.Time
	Expiry      time.Time
	DNSSEC      bool
	Nameservers []string
	Statuses    []string
	dnssecKnown bool
}

// Lookup resolves a domain: RDAP first, WHOIS on RDAP failure. A returned
// ErrNotRegistered is authoritative (the domain is available) and carries a
// Result with Registered=false and the Source that determined it.
func Lookup(ctx context.Context, domain string) (*Result, error) {
	domain, err := NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	res, err := rdapLookup(ctx, domain)
	if err == nil || errors.Is(err, ErrNotRegistered) {
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// RDAP transport/parse failure: fall back to WHOIS.
	return whoisLookup(ctx, domain)
}
