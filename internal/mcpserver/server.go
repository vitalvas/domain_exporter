package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.vitalvas.com/domain_exporter/internal/lookup"
	"golang.org/x/sync/errgroup"
)

// Registries throttle bursts, which would turn a long domain list into failures.
const maxParallelLookups int = 5

type lookupInput struct {
	Domain string `json:"domain" jsonschema:"DNS hostname without scheme, port or path, for example example.com"`
}

// Registered and DNSSEC are pointers so a failed lookup omits them instead of
// reporting the domain as available.
type record struct {
	Domain      string           `json:"domain"`
	Registered  *bool            `json:"registered,omitempty"`
	Source      lookup.Source    `json:"source,omitempty"`
	Created     time.Time        `json:"created,omitzero"`
	Updated     time.Time        `json:"updated,omitzero"`
	Expiry      time.Time        `json:"expiry,omitzero"`
	DNSSEC      *bool            `json:"dnssec,omitempty"`
	DNSSECDS    []dsRecord       `json:"dnssec_ds,omitempty"`
	DNSSECKeys  []keyRecord      `json:"dnssec_keys,omitempty"`
	Nameservers []string         `json:"nameservers,omitempty"`
	Statuses    []string         `json:"statuses,omitempty"`
	Registrar   *registrarRecord `json:"registrar,omitempty"`
	Error       string           `json:"error,omitempty"`
}

type registrarRecord struct {
	Name        string        `json:"name,omitempty"`
	IANAID      string        `json:"iana_id,omitempty"`
	Source      lookup.Source `json:"source,omitempty"`
	Updated     time.Time     `json:"updated,omitzero"`
	Expiry      time.Time     `json:"expiry,omitzero"`
	DNSSECDS    []dsRecord    `json:"dnssec_ds,omitempty"`
	Nameservers []string      `json:"nameservers,omitempty"`
	Statuses    []string      `json:"statuses,omitempty"`
	Error       string        `json:"error,omitempty"`
}

type dsRecord struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

type keyRecord struct {
	Flags     uint16 `json:"flags"`
	Protocol  uint8  `json:"protocol"`
	Algorithm uint8  `json:"algorithm"`
	PublicKey string `json:"public_key"`
}

type listOutput struct {
	Domains []record `json:"domains"`
}

type server struct {
	domains  []string
	timeout  time.Duration
	lookupFn lookup.Func
}

func NewHandler(domains []string, timeout time.Duration, lookupFn lookup.Func) http.Handler {
	s := &server{domains: domains, timeout: timeout, lookupFn: lookupFn}

	impl := &mcp.Implementation{Name: "domain_exporter"}
	if info, ok := debug.ReadBuildInfo(); ok {
		impl.Version = info.Main.Version
	}

	srv := mcp.NewServer(impl, nil)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "domain_lookup",
		Description: "Look up registration data for one domain: registration state, expiry, DNSSEC with its DS records and keys, nameservers and EPP statuses. Top-level fields come from the registry; the registrar section holds the registrar's own record, which can be out of sync.",
	}, s.domainLookup)
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "domain_list",
		Description: "Return registration data for every domain monitored by this exporter. Failed lookups carry an error field.",
	}, s.domainList)

	return mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{
			Stateless:                  true,
			JSONResponse:               true,
			DisableLocalhostProtection: true,
		},
	)
}

func (s *server) domainLookup(ctx context.Context, _ *mcp.CallToolRequest, in lookupInput) (*mcp.CallToolResult, record, error) {
	domain, err := lookup.NormalizeDomain(in.Domain)
	if err != nil {
		return nil, record{}, err
	}
	rec, err := s.fetch(ctx, domain)
	return nil, rec, err
}

func (s *server) domainList(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listOutput, error) {
	records := make([]record, len(s.domains))

	var group errgroup.Group
	group.SetLimit(maxParallelLookups)
	for i, domain := range s.domains {
		group.Go(func() error {
			rec, err := s.fetch(ctx, domain)
			if err != nil {
				rec = record{Domain: domain, Error: err.Error()}
			}
			records[i] = rec
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, listOutput{}, err
	}

	return nil, listOutput{Domains: records}, nil
}

func (s *server) fetch(ctx context.Context, domain string) (record, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	res, err := s.lookupFn(ctx, domain)
	if err != nil && !errors.Is(err, lookup.ErrNotRegistered) {
		return record{}, fmt.Errorf("lookup %s: %w", domain, err)
	}
	if res == nil {
		return record{}, fmt.Errorf("lookup %s: no data", domain)
	}

	rec := record{
		Domain:     domain,
		Registered: new(res.Registered),
		Source:     res.Source,
	}
	if !res.Registered {
		return rec, nil
	}

	rec.Created = res.Created
	rec.Updated = res.Updated
	rec.Expiry = res.Expiry
	rec.DNSSEC = new(res.DNSSEC)
	rec.DNSSECDS = dsRecords(res.DSRecords)
	for _, key := range res.KeyRecords {
		rec.DNSSECKeys = append(rec.DNSSECKeys, keyRecord(key))
	}
	rec.Nameservers = res.UniqueNameservers()
	rec.Statuses = res.UniqueStatuses()
	rec.Registrar = newRegistrarRecord(res)
	return rec, nil
}

func newRegistrarRecord(res *lookup.Result) *registrarRecord {
	if res.RegistrarName == "" && res.RegistrarID == "" && res.Registrar == nil && res.RegistrarErr == nil {
		return nil
	}

	rec := &registrarRecord{Name: res.RegistrarName, IANAID: res.RegistrarID}
	if res.RegistrarErr != nil {
		rec.Error = res.RegistrarErr.Error()
		return rec
	}
	if res.Registrar != nil {
		rec.Source = res.Registrar.Source
		rec.Updated = res.Registrar.Updated
		rec.Expiry = res.Registrar.Expiry
		rec.DNSSECDS = dsRecords(res.Registrar.DSRecords)
		rec.Nameservers = res.Registrar.UniqueNameservers()
		rec.Statuses = res.Registrar.UniqueStatuses()
	}
	return rec
}

func dsRecords(values []lookup.DSRecord) []dsRecord {
	var records []dsRecord
	for _, ds := range values {
		records = append(records, dsRecord(ds))
	}
	return records
}
