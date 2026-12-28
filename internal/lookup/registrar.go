package lookup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// registrarTimeout keeps a dead registrar server from using up the whole lookup
// timeout. It is a var so tests can shorten it.
var registrarTimeout = 5 * time.Second

// referral says where the registry sends clients for the registrar's own record.
type referral struct {
	domain      string
	rdapURL     string
	registrarID string
	whoisServer string
}

// WithRegistrar adds the registrar's own record to each registry result. The two
// can disagree, for example after a registry auto-renewal the registrar has not
// been paid for, so they are kept apart. A registrar failure is reported in
// RegistrarErr and never fails the lookup.
func WithRegistrar(registry Func, ttl time.Duration) Func {
	registrar := Cached(registrarLookup, ttl)

	return func(ctx context.Context, domain string) (*Result, error) {
		res, err := registry(ctx, domain)
		if err != nil || res == nil {
			return res, err
		}
		if res.registrarRDAP == "" && res.RegistrarID == "" && res.registrarWHOIS == "" {
			return res, nil
		}

		// The registry result is shared through its cache, so extend a copy.
		full := *res
		full.Registrar, full.RegistrarErr = registrar(ctx, referral{
			domain:      domain,
			rdapURL:     res.registrarRDAP,
			registrarID: res.RegistrarID,
			whoisServer: res.registrarWHOIS,
		})
		return &full, nil
	}
}

func registrarLookup(ctx context.Context, ref referral) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, registrarTimeout)
	defer cancel()

	res, err := registrarRDAPLookup(ctx, ref)
	if err != nil && ref.whoisServer != "" {
		rdapErr := err
		res, err = whoisRecord(ctx, ref.whoisServer, ref.domain)
		if err != nil {
			err = fmt.Errorf("%w; %w", rdapErr, err)
		}
	}
	if err != nil {
		// Not wrapped on purpose: a registrar timeout must be cached like any
		// failure, and a missing record does not mean the domain is available.
		return nil, fmt.Errorf("registrar: %v", err)
	}

	if !res.registrarExpiry.IsZero() {
		res.Expiry = res.registrarExpiry
	}
	for i, status := range res.Statuses {
		res.Statuses[i] = registrarStatus(status)
	}
	return res, nil
}

// registrarRDAPLookup finds the server by registrar ID when the registry gives no
// link, as in WHOIS responses. Some registrars no longer run a WHOIS server.
func registrarRDAPLookup(ctx context.Context, ref referral) (*Result, error) {
	if ref.rdapURL != "" {
		return rdapQuery(ctx, ref.rdapURL, ref.domain)
	}
	if ref.registrarID == "" {
		return nil, errors.New("rdap: no registrar link or ID")
	}
	base, err := registrarBootstrap.registrarURL(ctx, ref.registrarID)
	if err != nil {
		return nil, err
	}
	return rdapLookupAt(ctx, fmt.Sprintf("%s/domain/", strings.TrimSuffix(base, "/")), ref.domain)
}

// registrarStatus completes lock names that some registrars send without the
// "client" prefix. EPP has no unprefixed form, and a registrar sets client locks.
func registrarStatus(status string) string {
	switch status {
	case "deleteProhibited":
		return "clientDeleteProhibited"
	case "renewProhibited":
		return "clientRenewProhibited"
	case "transferProhibited":
		return "clientTransferProhibited"
	case "updateProhibited":
		return "clientUpdateProhibited"
	}
	return status
}

type rdapLink struct {
	Rel  string `json:"rel"`
	Type string `json:"type"`
	Href string `json:"href"`
}

type rdapEntity struct {
	Roles     []string        `json:"roles"`
	Port43    string          `json:"port43"`
	PublicIDs json.RawMessage `json:"publicIds"`
	VCard     json.RawMessage `json:"vcardArray"`
}

type rdapPublicID struct {
	Type       string `json:"type"`
	Identifier string `json:"identifier"`
}

func (r *Result) setRegistrar(entities, links json.RawMessage) {
	for _, link := range decodeEach[rdapLink](links) {
		if strings.EqualFold(link.Rel, "related") && strings.EqualFold(link.Type, "application/rdap+json") {
			r.registrarRDAP = link.Href
			break
		}
	}

	for _, entity := range decodeEach[rdapEntity](entities) {
		if !slices.Contains(entity.Roles, "registrar") {
			continue
		}
		r.RegistrarName = vcardName(entity.VCard)
		r.registrarWHOIS = entity.Port43
		for _, id := range decodeEach[rdapPublicID](entity.PublicIDs) {
			if strings.EqualFold(id.Type, "IANA Registrar ID") {
				r.RegistrarID = id.Identifier
			}
		}
		return
	}
}

// vcardName reads the "fn" property of a jCard (RFC 7095), where each property
// is an array of name, parameters, type and value.
func vcardName(raw json.RawMessage) string {
	card := decodeEach[json.RawMessage](raw)
	if len(card) < 2 {
		return ""
	}
	for _, property := range decodeEach[[]any](card[1]) {
		if len(property) < 4 || property[0] != "fn" {
			continue
		}
		if name, ok := property[3].(string); ok {
			return strings.TrimSpace(name)
		}
	}
	return ""
}
