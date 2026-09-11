package lookup

import (
	"context"
	"sync"
	"time"

	"github.com/vitalvas/gokit/arccache"
)

type Func func(context.Context, string) (*Result, error)

type entry struct {
	res *Result
	err error
}

// Cache memoizes lookups per domain for a TTL, so frequent Prometheus scrapes
// do not hammer WHOIS/RDAP servers. Both successes and failures are cached
// (a failing lookup must not be retried on every scrape). Concurrent misses
// for the same domain are collapsed into a single upstream lookup.
type Cache struct {
	ttl   time.Duration
	fn    Func
	arc   *arccache.ARC[string, entry]
	mu    sync.Mutex
	locks map[string]*sync.Mutex // per-domain lock to dedupe concurrent misses
}

// NewCache wraps fn with a TTL cache; ttl <= 0 disables caching.
func NewCache(fn Func, ttl time.Duration) *Cache {
	return &Cache{
		ttl:   ttl,
		fn:    fn,
		arc:   arccache.New[string, entry](1024),
		locks: make(map[string]*sync.Mutex),
	}
}

// Get serves a fresh cached result, else performs the lookup. Only one lookup
// per domain runs at a time; racing callers wait and share the result.
func (c *Cache) Get(ctx context.Context, domain string) (*Result, error) {
	if c.ttl <= 0 {
		return c.fn(ctx, domain)
	}

	if e, ok := c.arc.Get(domain); ok {
		return e.res, e.err
	}

	// Serialize misses per domain so only one caller hits upstream.
	lock := c.lockFor(domain)
	lock.Lock()
	defer lock.Unlock()

	// Re-check: another caller may have populated the cache while we waited.
	if e, ok := c.arc.Get(domain); ok {
		return e.res, e.err
	}

	res, err := c.fn(ctx, domain)
	c.arc.Set(domain, entry{res: res, err: err}, c.ttl)

	return res, err
}

func (c *Cache) lockFor(domain string) *sync.Mutex {
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.locks[domain]
	if !ok {
		l = &sync.Mutex{}
		c.locks[domain] = l
	}
	return l
}
