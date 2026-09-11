package lookup

import (
	"context"
	"errors"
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
	locks map[string]chan struct{} // active lookups only
}

// NewCache wraps fn with a TTL cache; ttl <= 0 disables caching.
func NewCache(fn Func, ttl time.Duration) *Cache {
	return &Cache{
		ttl:   ttl,
		fn:    fn,
		arc:   arccache.New[string, entry](1024),
		locks: make(map[string]chan struct{}),
	}
}

// Get serves a fresh cached result, else performs the lookup. Only one lookup
// per domain runs at a time; racing callers wait and share the result.
func (c *Cache) Get(ctx context.Context, domain string) (*Result, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.ttl <= 0 {
		return c.fn(ctx, domain)
	}

	if e, ok := c.arc.Get(domain); ok {
		return e.res, e.err
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		c.mu.Lock()
		if e, ok := c.arc.Get(domain); ok {
			c.mu.Unlock()
			return e.res, e.err
		}
		if done, ok := c.locks[domain]; ok {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-done:
				continue
			}
		}
		c.locks[domain] = make(chan struct{})
		c.mu.Unlock()
		break
	}
	defer func() {
		c.mu.Lock()
		close(c.locks[domain])
		delete(c.locks, domain)
		c.mu.Unlock()
	}()

	res, err := c.fn(ctx, domain)
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		c.arc.Set(domain, entry{res: res, err: err}, c.ttl)
	}

	return res, err
}
