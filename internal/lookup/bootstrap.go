package lookup

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.vitalvas.com/gokit/arccache"
)

const (
	bootstrapTTL      time.Duration = 7 * 24 * time.Hour
	bootstrapRetryTTL time.Duration = time.Hour
)

type listKey string

// lastList never expires, so it can stand in when refreshing currentList fails.
const (
	currentList listKey = "current"
	lastList    listKey = "last"
)

// The lists are vars so tests can redirect RDAP lookups to a local server.
var (
	// rdapBootstrap maps a TLD to its registry's RDAP server (RFC 9224). Asking
	// registries directly avoids the rate limits of a shared redirector such as
	// rdap.org.
	rdapBootstrap = newBootstrap("https://data.iana.org/rdap/dns.json", parseRegistries)

	// registrarBootstrap maps an IANA registrar ID to the registrar's RDAP server.
	registrarBootstrap = newBootstrap("https://www.iana.org/assignments/registrar-ids/registrar-ids-1.csv", parseRegistrars)
)

type bootstrap struct {
	url   string
	parse func([]byte) (map[string]string, error)
	lists *arccache.ARC[listKey, map[string]string]
}

func newBootstrap(url string, parse func([]byte) (map[string]string, error)) *bootstrap {
	return &bootstrap{
		url:   url,
		parse: parse,
		lists: arccache.New[listKey, map[string]string](2),
	}
}

func (b *bootstrap) services(ctx context.Context) (map[string]string, error) {
	return b.lists.GetOrLoad(ctx, currentList, func(ctx context.Context) (map[string]string, time.Duration, error) {
		services, err := b.fetch(ctx)
		if err != nil {
			// The list rarely changes, so a stale copy beats losing RDAP.
			if last, ok := b.lists.Get(lastList); ok {
				return last, bootstrapRetryTTL, nil
			}
			return nil, 0, fmt.Errorf("rdap: bootstrap: %w", err)
		}
		b.lists.Set(lastList, services, 0)
		return services, bootstrapTTL, nil
	})
}

func (b *bootstrap) baseURL(ctx context.Context, domain string) (string, error) {
	services, err := b.services(ctx)
	if err != nil {
		return "", err
	}

	// RFC 9224 selects the longest matching suffix.
	for suffix := domain; suffix != ""; {
		if base, ok := services[suffix]; ok {
			return base, nil
		}
		_, suffix, _ = strings.Cut(suffix, ".")
	}
	return "", fmt.Errorf("rdap: no service for %q", domain)
}

func (b *bootstrap) registrarURL(ctx context.Context, id string) (string, error) {
	services, err := b.services(ctx)
	if err != nil {
		return "", err
	}
	base, ok := services[id]
	if !ok {
		return "", fmt.Errorf("rdap: no service for registrar %q", id)
	}
	return base, nil
}

func (b *bootstrap) fetch(ctx context.Context) (map[string]string, error) {
	status, body, err := rdapGet(ctx, b.url)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", status)
	}

	services, err := b.parse(body)
	if err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if len(services) == 0 {
		return nil, errors.New("no services in the list")
	}
	return services, nil
}

func parseRegistries(body []byte) (map[string]string, error) {
	// Each service is a pair: a list of TLDs and a list of base URLs.
	var list struct {
		Services [][][]string `json:"services"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}

	services := make(map[string]string)
	for _, service := range list.Services {
		if len(service) != 2 || len(service[1]) == 0 {
			continue
		}
		base := service[1][0]
		for _, candidate := range service[1] {
			if strings.HasPrefix(candidate, "https://") {
				base = candidate
				break
			}
		}
		for _, tld := range service[0] {
			services[strings.ToLower(tld)] = base
		}
	}
	return services, nil
}

func parseRegistrars(body []byte) (map[string]string, error) {
	rows, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("empty registrar list")
	}
	id := slices.Index(rows[0], "ID")
	server := slices.Index(rows[0], "RDAP Base URL")
	if id < 0 || server < 0 {
		return nil, errors.New("unexpected registrar list header")
	}

	services := make(map[string]string)
	for _, row := range rows[1:] {
		if row[server] != "" {
			services[row[id]] = row[server]
		}
	}
	return services, nil
}
