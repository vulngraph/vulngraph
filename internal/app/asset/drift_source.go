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
	read, err := s.Read(ctx, DriftQuery{Since: since, Limit: limit, WithFindings: true})
	if err != nil {
		return nil, err
	}
	return read.Events, nil
}

// KindRead is Events narrowed to one kind ("" is every kind) by the queries
// themselves, so the limit applies to that kind alone, and it reports whether
// the read hit its limit.
func (s *DriftSource) KindRead(ctx context.Context, since time.Duration, limit int, kind DriftKind) (DriftRead, error) {
	return s.Read(ctx, DriftQuery{Since: since, Limit: limit, Kind: kind, WithFindings: true})
}

// Recent is Events without the per-event findings lookup, and it reports
// whether the read hit its limit. It serves callers that only count and name
// the changes.
func (s *DriftSource) Recent(ctx context.Context, since time.Duration, limit int) (DriftRead, error) {
	return s.Read(ctx, DriftQuery{Since: since, Limit: limit})
}

// RecentKind is Recent narrowed to one kind by the queries themselves, so the
// limit applies to that kind alone.
func (s *DriftSource) RecentKind(ctx context.Context, since time.Duration, limit int, kind DriftKind) (DriftRead, error) {
	return s.Read(ctx, DriftQuery{Since: since, Limit: limit, Kind: kind})
}

// Read is one page of the drift feed: q.After continues it, and the read's
// Next is where the following page starts.
func (s *DriftSource) Read(ctx context.Context, q DriftQuery) (DriftRead, error) {
	var (
		read DriftRead
		err  error
	)
	if s.pool != nil {
		read, err = s.repo.ReadPGDrift(ctx, s.pool, q)
	} else {
		read, err = s.repo.ReadDrift(ctx, q)
	}
	if err != nil {
		return DriftRead{}, fmt.Errorf("drift events: %w", err)
	}
	return read, nil
}
