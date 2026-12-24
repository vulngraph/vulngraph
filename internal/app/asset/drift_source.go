package asset

import (
	"context"
	"fmt"
	"time"
)

// DriftSource reads drift events from Postgres when a pool is wired (it
// surfaces changed assets as well as new ones) and from ClickHouse alone
// otherwise. The HTTP handler and the estate overview share it.
type DriftSource struct {
	repo DriftRepo
	pool pgDriftPool // nil = ClickHouse-only fallback
}

// NewDriftSource constructs a DriftSource over repo and an optional pool.
func NewDriftSource(repo *CHRepo, pool pgDriftPool) *DriftSource {
	return &DriftSource{repo: repo, pool: pool}
}

// Events returns inventory changes within since, newest first, at most limit,
// each with its open-finding count.
func (s *DriftSource) Events(ctx context.Context, since time.Duration, limit int) ([]DriftEvent, error) {
	read, err := s.EventsRead(ctx, since, limit)
	if err != nil {
		return nil, err
	}
	return read.Events, nil
}

// EventsRead is Events plus whether the read hit its limit, so a caller can say
// the list is not the whole window.
func (s *DriftSource) EventsRead(ctx context.Context, since time.Duration, limit int) (DriftRead, error) {
	return s.read(ctx, since, limit, "", true)
}

// KindRead is EventsRead narrowed to one kind ("" is every kind) by the
// queries themselves, so the limit applies to that kind alone.
func (s *DriftSource) KindRead(ctx context.Context, since time.Duration, limit int, kind DriftKind) (DriftRead, error) {
	return s.read(ctx, since, limit, kind, true)
}

// Recent is Events without the per-event findings lookup, and it reports
// whether the read hit its limit. It serves callers that only count and name
// the changes.
func (s *DriftSource) Recent(ctx context.Context, since time.Duration, limit int) (DriftRead, error) {
	return s.read(ctx, since, limit, "", false)
}

func (s *DriftSource) read(ctx context.Context, since time.Duration, limit int, kind DriftKind, withFindings bool) (DriftRead, error) {
	var (
		read DriftRead
		err  error
	)
	if s.pool != nil {
		read, err = s.repo.ReadPGDrift(ctx, s.pool, since, limit, kind, withFindings)
	} else {
		read, err = s.repo.ReadDrift(ctx, since, limit, kind, withFindings)
	}
	if err != nil {
		return DriftRead{}, fmt.Errorf("drift events: %w", err)
	}
	return read, nil
}
