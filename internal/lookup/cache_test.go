package lookup

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCache(t *testing.T) {
	ctx := context.Background()

	t.Run("hit within TTL does not call upstream twice", func(t *testing.T) {
		var calls int32
		c := NewCache(func(context.Context, string) (*Result, error) {
			atomic.AddInt32(&calls, 1)
			return &Result{Registered: true}, nil
		}, time.Hour)

		for i := 0; i < 5; i++ {
			res, err := c.Get(ctx, "example.com")
			require.NoError(t, err)
			assert.True(t, res.Registered)
		}
		assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "only first Get hits upstream")
	})

	t.Run("errors are cached", func(t *testing.T) {
		var calls int32
		wantErr := errors.New("boom")
		c := NewCache(func(context.Context, string) (*Result, error) {
			atomic.AddInt32(&calls, 1)
			return nil, wantErr
		}, time.Hour)

		for i := 0; i < 3; i++ {
			_, err := c.Get(ctx, "example.com")
			assert.ErrorIs(t, err, wantErr)
		}
		assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "failed lookup is not retried per scrape")
	})

	t.Run("distinct domains cached independently", func(t *testing.T) {
		var calls int32
		c := NewCache(func(context.Context, string) (*Result, error) {
			atomic.AddInt32(&calls, 1)
			return &Result{}, nil
		}, time.Hour)

		_, _ = c.Get(ctx, "a.com")
		_, _ = c.Get(ctx, "b.com")
		_, _ = c.Get(ctx, "a.com")
		assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
	})

	t.Run("ttl<=0 disables caching", func(t *testing.T) {
		var calls int32
		c := NewCache(func(context.Context, string) (*Result, error) {
			atomic.AddInt32(&calls, 1)
			return &Result{}, nil
		}, 0)

		_, _ = c.Get(ctx, "example.com")
		_, _ = c.Get(ctx, "example.com")
		assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
	})

	t.Run("expired entry is refetched", func(t *testing.T) {
		var calls int32
		c := NewCache(func(context.Context, string) (*Result, error) {
			atomic.AddInt32(&calls, 1)
			return &Result{}, nil
		}, 20*time.Millisecond)

		_, _ = c.Get(ctx, "example.com")
		time.Sleep(40 * time.Millisecond)
		_, _ = c.Get(ctx, "example.com")
		assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
	})

	t.Run("concurrent misses collapse to one upstream call", func(t *testing.T) {
		var calls int32
		c := NewCache(func(context.Context, string) (*Result, error) {
			atomic.AddInt32(&calls, 1)
			time.Sleep(20 * time.Millisecond) // widen the race window
			return &Result{Registered: true}, nil
		}, time.Hour)

		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := c.Get(ctx, "example.com")
				assert.NoError(t, err)
			}()
		}
		wg.Wait()
		assert.Equal(t, int32(1), atomic.LoadInt32(&calls), "singleflight per domain")
	})
}

func TestCacheCanceledWaiterAndCleanup(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	c := NewCache(func(context.Context, string) (*Result, error) {
		close(started)
		<-release
		return &Result{Registered: true}, nil
	}, time.Hour)
	done := make(chan struct{})
	go func() { defer close(done); _, _ = c.Get(context.Background(), "example.com") }()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	waiter := make(chan error, 1)
	go func() { _, err := c.Get(ctx, "example.com"); waiter <- err }()
	select {
	case err := <-waiter:
		assert.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(time.Second):
		t.Error("cache waiter ignored its deadline")
	}
	close(release)
	<-done
	c.mu.Lock()
	assert.Empty(t, c.locks)
	c.mu.Unlock()
}

func TestCacheDoesNotCacheCancellation(t *testing.T) {
	calls := 0
	c := NewCache(func(context.Context, string) (*Result, error) {
		calls++
		if calls == 1 {
			return nil, context.Canceled
		}
		return &Result{Registered: true}, nil
	}, time.Hour)
	_, err := c.Get(context.Background(), "example.com")
	require.ErrorIs(t, err, context.Canceled)
	_, err = c.Get(context.Background(), "example.com")
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}
