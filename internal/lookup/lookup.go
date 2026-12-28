package lookup

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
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
	DSRecords   []DSRecord
	KeyRecords  []KeyRecord
	Nameservers []string
	Statuses    []string

	// The registry's view of who the registrar is.
	RegistrarName string
	RegistrarID   string // IANA registrar ID

	// The registrar's own record, set by WithRegistrar. Both are nil when the
	// registry names no registrar server.
	Registrar    *Result
	RegistrarErr error

	registrarRDAP   string
	registrarWHOIS  string
	registrarExpiry time.Time
}

func (r *Result) UniqueNameservers() []string {
	// Filter before lowercasing: ToLower turns invalid UTF-8 into valid U+FFFD.
	names := uniqueValid(r.Nameservers)
	for i, ns := range names {
		names[i] = strings.TrimSuffix(strings.ToLower(ns), ".")
	}
	return uniqueValid(names)
}

func (r *Result) UniqueStatuses() []string {
	return uniqueValid(r.Statuses)
}

// uniqueValid drops invalid UTF-8 because registries return it and neither
// metric labels nor JSON can carry it.
func uniqueValid(values []string) []string {
	var unique []string
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && utf8.ValidString(value) && !slices.Contains(unique, value) {
			unique = append(unique, value)
		}
	}
	return unique
}

// Lookup resolves a domain: RDAP first, WHOIS on RDAP failure. A returned
// ErrNotRegistered is authoritative (the domain is available) and carries a
// Result with Registered=false and the Source that determined it.
func Lookup(ctx context.Context, domain string) (*Result, error) {
	domain, err := NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	res, rdapErr := rdapLookup(ctx, domain)
	if rdapErr == nil || errors.Is(rdapErr, ErrNotRegistered) {
		return res, rdapErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// RDAP transport/parse failure: fall back to WHOIS.
	res, err = whoisLookup(ctx, domain)
	if err != nil && !errors.Is(err, ErrNotRegistered) {
		return nil, fmt.Errorf("%w; %w", rdapErr, err)
	}
	return res, err
}
