package lookup

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCached(t *testing.T) {
	t.Run("success is cached", func(t *testing.T) {
		calls := 0
		get := Cached(func(_ context.Context, domain string) (*Result, error) {
			calls++
			assert.Equal(t, "example.com", domain)
			return &Result{Registered: true}, nil
		}, time.Hour)

		for range 3 {
			res, err := get(t.Context(), "example.com")
			require.NoError(t, err)
			assert.True(t, res.Registered)
		}
		assert.Equal(t, 1, calls)
	})

	t.Run("failure is cached", func(t *testing.T) {
		calls := 0
		wantErr := errors.New("boom")
		get := Cached(func(context.Context, string) (*Result, error) {
			calls++
			return nil, wantErr
		}, time.Hour)

		for range 3 {
			_, err := get(t.Context(), "example.com")
			assert.ErrorIs(t, err, wantErr)
		}
		assert.Equal(t, 1, calls)
	})

	t.Run("not registered keeps its result", func(t *testing.T) {
		calls := 0
		get := Cached(func(context.Context, string) (*Result, error) {
			calls++
			return &Result{Source: SourceRDAP}, ErrNotRegistered
		}, time.Hour)

		for range 2 {
			res, err := get(t.Context(), "example.com")
			require.ErrorIs(t, err, ErrNotRegistered)
			assert.Equal(t, SourceRDAP, res.Source)
		}
		assert.Equal(t, 1, calls)
	})

	for _, tc := range []struct {
		name  string
		err   error
		ttl   time.Duration
		fresh time.Duration
	}{
		{"failure expires after 5 minutes", errors.New("boom"), 6 * time.Hour, 5 * time.Minute},
		{"failure never outlives a shorter ttl", errors.New("boom"), time.Minute, time.Minute},
		{"not registered uses the full ttl", ErrNotRegistered, 6 * time.Hour, 6 * time.Hour},
		{"success uses the full ttl", nil, 6 * time.Hour, 6 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				get := Cached(func(context.Context, string) (*Result, error) {
					calls++
					return &Result{}, tc.err
				}, tc.ttl)

				_, err := get(t.Context(), "example.com")
				require.ErrorIs(t, err, tc.err)

				time.Sleep(tc.fresh - time.Second)
				_, err = get(t.Context(), "example.com")
				require.ErrorIs(t, err, tc.err)
				assert.Equal(t, 1, calls, "still cached")

				time.Sleep(2 * time.Second)
				_, err = get(t.Context(), "example.com")
				require.ErrorIs(t, err, tc.err)
				assert.Equal(t, 2, calls, "expired")
			})
		})
	}

	for _, ctxErr := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(ctxErr.Error(), func(t *testing.T) {
			calls := 0
			get := Cached(func(context.Context, string) (*Result, error) {
				calls++
				if calls == 1 {
					return nil, ctxErr
				}
				return &Result{Registered: true}, nil
			}, time.Hour)

			_, err := get(t.Context(), "example.com")
			require.ErrorIs(t, err, ctxErr)
			_, err = get(t.Context(), "example.com")
			require.NoError(t, err)
			assert.Equal(t, 2, calls)
		})
	}

	t.Run("failure after the context ended is not cached", func(t *testing.T) {
		calls := 0
		ctx, cancel := context.WithCancel(t.Context())
		get := Cached(func(context.Context, string) (*Result, error) {
			calls++
			if calls == 1 {
				cancel()
				return nil, errors.New("connection closed")
			}
			return &Result{Registered: true}, nil
		}, time.Hour)

		_, err := get(ctx, "example.com")
		require.Error(t, err)
		_, err = get(t.Context(), "example.com")
		require.NoError(t, err)
		assert.Equal(t, 2, calls)
	})

	t.Run("ended context skips the lookup", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		get := Cached(func(context.Context, string) (*Result, error) {
			t.Error("lookup must not run")
			return nil, nil
		}, time.Hour)

		_, err := get(ctx, "example.com")
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("zero ttl disables caching", func(t *testing.T) {
		calls := 0
		get := Cached(func(context.Context, string) (*Result, error) {
			calls++
			return &Result{}, nil
		}, 0)

		for range 2 {
			_, err := get(t.Context(), "example.com")
			require.NoError(t, err)
		}
		assert.Equal(t, 2, calls)
	})
}
