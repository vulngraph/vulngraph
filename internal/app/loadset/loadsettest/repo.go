// Package loadsettest provides an in-memory loadset.Repo so other domains'
// unit tests can run the real marker protocol without Postgres.
package loadsettest

import (
	"context"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/loadset"
)

// Repo is a mutex-serialised loadset.Repo. The version starts at 1, as the
// migration seeds it.
type Repo struct {
	mu      sync.Mutex
	version uint64
	rows    map[string]loadset.Row
}

func NewRepo() *Repo { return &Repo{version: 1, rows: map[string]loadset.Row{}} }

func (r *Repo) State(context.Context) (loadset.State, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := loadset.State{Version: r.version}
	for _, row := range r.rows {
		st.WritesOpen = st.WritesOpen || row.Open
	}
	return st, nil
}

func (r *Repo) Update(_ context.Context, key string, fn func(loadset.Row, bool) loadset.Change) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	row, found := r.rows[key]
	c := fn(row, found)
	if c.Row != nil {
		r.rows[key] = *c.Row
	}
	if c.Delete {
		delete(r.rows, key)
	}
	r.apply(c)
	return nil
}

func (r *Repo) apply(c loadset.Change) {
	if c.InvalidateAll {
		for k, row := range r.rows {
			row.Digest, row.Overlapped = nil, row.Overlapped || row.Open
			r.rows[k] = row
		}
	}
	if c.Bump {
		r.version++
	}
}

func (r *Repo) Reap(_ context.Context, before time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	reaped := false
	for k, row := range r.rows {
		if row.Open && row.OpenedAt.Before(before) {
			delete(r.rows, k)
			reaped = true
		}
	}
	if reaped {
		r.apply(loadset.Change{InvalidateAll: true, Bump: true})
	}
	return nil
}

// Age moves key's stored times into the past, as if by had passed since.
func (r *Repo) Age(key string, by time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rows[key]
	row.OpenedAt = row.OpenedAt.Add(-by)
	if !row.WrittenAt.IsZero() {
		row.WrittenAt = row.WrittenAt.Add(-by)
	}
	r.rows[key] = row
}

// Row returns the stored row for key.
func (r *Repo) Row(key string) (loadset.Row, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row, ok := r.rows[key]
	return row, ok
}
