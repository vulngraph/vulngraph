// Package readcache provides a bounded, short-lived cache for read responses.
package readcache

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type entry[T any] struct {
	value     T
	expiresAt time.Time
}

type flight[T any] struct {
	done  chan struct{}
	value T
	err   error
}

// Cache stores at most maxEntries values and tracks at most maxEntries loads.
// Values must not be mutated after they are returned by the loader.
type Cache[T any] struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	generation uint64
	entries    map[string]entry[T]
	flights    map[string]*flight[T]
}

func New[T any](ttl time.Duration, maxEntries int) *Cache[T] {
	return &Cache[T]{ttl: ttl, maxEntries: maxEntries, entries: make(map[string]entry[T]), flights: make(map[string]*flight[T])}
}

// GetOrLoad runs the loader in the leader's goroutine and context. A follower
// may leave independently; a failed or cancelled leader is never cached.
func (c *Cache[T]) GetOrLoad(ctx context.Context, key string, load func(context.Context) (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	// Do not retain arbitrarily large query strings as cache keys.
	if len(key) > 8192 {
		return load(ctx)
	}
	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		c.mu.Lock()
		now := time.Now()
		if e, ok := c.entries[key]; ok && now.Before(e.expiresAt) {
			c.mu.Unlock()
			return e.value, nil
		}
		if f, ok := c.flights[key]; ok {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-f.done:
				if (errors.Is(f.err, context.Canceled) || errors.Is(f.err, context.DeadlineExceeded)) && ctx.Err() == nil {
					continue
				}
				if err := ctx.Err(); err != nil {
					return zero, err
				}
				return f.value, f.err
			}
		}
		if c.maxEntries <= 0 || c.ttl <= 0 || len(c.flights) >= c.maxEntries {
			c.mu.Unlock()
			return load(ctx)
		}
		f := &flight[T]{done: make(chan struct{}), err: errors.New("readcache: loader panicked")}
		c.flights[key] = f
		generation := c.generation
		c.mu.Unlock()
		defer func() {
			c.mu.Lock()
			if c.flights[key] == f {
				delete(c.flights, key)
			}
			if f.err == nil && generation == c.generation {
				now := time.Now()
				for k, e := range c.entries {
					if !now.Before(e.expiresAt) {
						delete(c.entries, k)
					}
				}
				if len(c.entries) >= c.maxEntries {
					var oldestKey string
					var oldest time.Time
					for k, e := range c.entries {
						if oldest.IsZero() || e.expiresAt.Before(oldest) {
							oldestKey, oldest = k, e.expiresAt
						}
					}
					delete(c.entries, oldestKey)
				}
				c.entries[key] = entry[T]{value: f.value, expiresAt: now.Add(c.ttl)}
			}
			close(f.done)
			c.mu.Unlock()
		}()
		f.value, f.err = load(ctx)
		if f.err == nil && ctx.Err() != nil {
			f.err = ctx.Err()
		}
		return f.value, f.err
	}
}

// Invalidate also detaches old flights so new readers cannot join them.
func (c *Cache[T]) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	clear(c.entries)
	clear(c.flights)
}

// ScopeKey encodes each component separately to avoid delimiter collisions.
// Callers must include any other response-shaping authorization attributes.
func ScopeKey(ctx context.Context, parts ...string) string {
	scope, scoped := estatescope.From(ctx)
	var key strings.Builder
	accounts := []string(nil)
	if scoped {
		key.WriteString("scoped:")
		accounts = scope.Accounts()
	} else {
		key.WriteString("unscoped|")
	}
	writeParts := func(values []string) {
		key.WriteString(strconv.Itoa(len(values)))
		key.WriteByte('|')
		for _, value := range values {
			key.WriteString(strconv.Itoa(len(value)))
			key.WriteByte(':')
			key.WriteString(value)
		}
	}
	writeParts(accounts)
	writeParts(parts)
	return key.String()
}
