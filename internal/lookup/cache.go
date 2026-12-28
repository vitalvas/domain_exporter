package lookup

import (
	"context"
	"errors"
	"time"

	"go.vitalvas.com/gokit/arccache"
)

type Func func(context.Context, string) (*Result, error)

type entry struct {
	res *Result
	err error
}

// Long enough that a failing domain is not retried on every scrape, short enough
// that a temporary registry error clears quickly.
const failureTTL time.Duration = 5 * time.Minute

// Cached wraps fn with a per-key cache; ttl <= 0 disables caching. Failures
// are kept for at most failureTTL. Canceled and timed-out lookups are not cached.
func Cached[K comparable](fn func(context.Context, K) (*Result, error), ttl time.Duration) func(context.Context, K) (*Result, error) {
	if ttl <= 0 {
		return fn
	}

	cache := arccache.New[K, entry](1024)
	return func(ctx context.Context, key K) (*Result, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		e, err := cache.GetOrLoad(ctx, key, func(ctx context.Context) (entry, time.Duration, error) {
			res, err := fn(ctx, key)
			if err != nil && (ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return entry{}, 0, err
			}
			if err != nil && !errors.Is(err, ErrNotRegistered) {
				return entry{res: res, err: err}, min(ttl, failureTTL), nil
			}
			return entry{res: res, err: err}, ttl, nil
		})
		if err != nil {
			return nil, err
		}
		return e.res, e.err
	}
}
