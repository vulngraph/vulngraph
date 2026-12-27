package ratebudget

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Store keeps the buckets every worker shares. Spend is Spend (bucket.go)
// applied to key's stored bucket under a lock, at the caller's now.
type Store interface {
	Spend(ctx context.Context, key string, lim Limit, want float64, pause, now time.Time) (granted float64, wait time.Duration, err error)
}

// Clock is the time a Limiter runs on; tests use a fake one.
type Clock interface {
	Now() time.Time
	// Sleep returns after d, or ctx's error when ctx ends first.
	Sleep(ctx context.Context, d time.Duration) error
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// maxSleep bounds one wait between asks, so a pause another worker lifts or
// tokens another worker leaves unspent are seen soon.
const maxSleep = 2 * time.Second

// Limiter is collect.RateBudget over a Store, one per process. It holds the
// tokens it leased for each key and spends them before asking again.
//
// When the store cannot be read, a key falls back to a bucket of its own in
// this process at the same Limit, so each worker still keeps to the budget on
// its own; the fallback is logged once per key, as the workers together may
// then exceed it.
type Limiter struct {
	store Store
	clock Clock

	mu       sync.Mutex
	held     map[string]float64
	fallback map[string]*State
	asking   map[string]*sync.Mutex
}

// New is a Limiter over store on the wall clock.
func New(store Store) *Limiter { return NewWithClock(store, realClock{}) }

// NewWithClock is New on clock.
func NewWithClock(store Store, clock Clock) *Limiter {
	return &Limiter{store: store, clock: clock, held: map[string]float64{}, fallback: map[string]*State{}, asking: map[string]*sync.Mutex{}}
}

var _ collect.RateBudget = (*Limiter)(nil)

// Wait implements collect.RateBudget. A key with no budget (LimitFor) returns
// at once, without a store round trip.
func (l *Limiter) Wait(ctx context.Context, key string) error {
	lim, budgeted := LimitFor(key)
	if !budgeted {
		return nil
	}
	for {
		if l.takeHeld(key) {
			return nil
		}
		// One caller per key asks the store at a time; the rest take from
		// the lease it brings back.
		asking := l.asker(key)
		asking.Lock()
		if l.takeHeld(key) {
			asking.Unlock()
			return nil
		}
		granted, wait, err := l.spend(ctx, key, lim, leaseSize(lim), time.Time{})
		if granted >= 1 {
			l.mu.Lock()
			l.held[key] += granted - 1
			l.mu.Unlock()
		}
		asking.Unlock()
		if err != nil {
			return err
		}
		if granted >= 1 {
			return nil
		}
		if deadline, ok := ctx.Deadline(); ok && l.clock.Now().Add(wait).After(deadline) {
			return fmt.Errorf("Wait %s: next call in %s: %w", key, wait.Round(time.Millisecond), collect.ErrRateBudget)
		}
		if err := l.clock.Sleep(ctx, min(wait, maxSleep)); err != nil {
			return fmt.Errorf("Wait %s: %w", key, err)
		}
	}
}

// Pause implements collect.RateBudget. The tokens this process holds for key
// are dropped: they were leased before the provider said to slow down.
func (l *Limiter) Pause(ctx context.Context, key string, until time.Time) {
	lim, budgeted := LimitFor(key)
	if !budgeted {
		return
	}
	l.mu.Lock()
	delete(l.held, key)
	l.mu.Unlock()
	if _, _, err := l.spend(ctx, key, lim, 0, until); err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("key", key).Msg("rate budget: pause not recorded")
	}
}

// asker is key's lock for asking the store.
func (l *Limiter) asker(key string) *sync.Mutex {
	l.mu.Lock()
	defer l.mu.Unlock()
	m, ok := l.asking[key]
	if !ok {
		m = &sync.Mutex{}
		l.asking[key] = m
	}
	return m
}

func (l *Limiter) takeHeld(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[key] >= 1 {
		l.held[key]--
		return true
	}
	return false
}

// spend asks the store, or this process's own bucket for key when the store
// fails. Only ctx ending is an error.
func (l *Limiter) spend(ctx context.Context, key string, lim Limit, want float64, pause time.Time) (float64, time.Duration, error) {
	now := l.clock.Now()
	granted, wait, err := l.store.Spend(ctx, key, lim, want, pause, now)
	if err == nil {
		return granted, wait, nil
	}
	if ctx.Err() != nil {
		return 0, 0, fmt.Errorf("spend %s: %w", key, ctx.Err())
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s, ok := l.fallback[key]
	if !ok {
		log.FromContext(ctx).Warn().Err(err).Str("key", key).
			Msg("rate budget: shared store unreadable — this worker keeps the budget on its own; workers together may exceed it")
		s = &State{Tokens: lim.Burst, RefilledAt: now}
		l.fallback[key] = s
	}
	next, granted, wait := Spend(*s, lim, want, pause, now)
	*s = next
	return granted, wait, nil
}
