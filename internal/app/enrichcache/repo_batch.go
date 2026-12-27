package enrichcache

import (
	"context"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

func (r *PGRepo) GetBatch(ctx context.Context, ids []string) (map[string]Entry, error) {
	if len(ids) > 128 {
		return nil, fmt.Errorf("GetBatch: at most 128 finding IDs")
	}
	rows, err := r.q.GetEnrichCacheBatch(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("GetBatch: %w", err)
	}
	out := make(map[string]Entry, len(rows))
	for _, row := range rows {
		out[row.FindingID] = Entry{FindingID: row.FindingID, InputFP: row.InputFp, ContextFP: row.ContextFp,
			ScoreBand: row.ScoreBand, EnrichedAt: row.EnrichedAt,
			Graph: GraphContext{Exposed: row.GraphExposed, PrivescBucket: row.GraphPrivesc, ReachBucket: row.GraphReach},
			Key:   Key{Source: row.Source, CheckID: row.CheckID, Type: row.FindingType}}
	}
	return out, nil
}

func cacheBatchParams(entries []Entry) (sqlcgen.UpsertEnrichCacheBatchParams, error) {
	if len(entries) > 128 {
		return sqlcgen.UpsertEnrichCacheBatchParams{}, fmt.Errorf("cacheBatchParams: at most 128 entries")
	}
	if len(entries) == 0 {
		return sqlcgen.UpsertEnrichCacheBatchParams{}, nil
	}
	var params sqlcgen.UpsertEnrichCacheBatchParams
	seen := make(map[string]bool, len(entries))
	bytes := 0
	for _, e := range entries {
		if e.FindingID == "" || seen[e.FindingID] {
			return sqlcgen.UpsertEnrichCacheBatchParams{}, fmt.Errorf("cacheBatchParams: empty or repeated finding ID")
		}
		seen[e.FindingID] = true
		bytes += len(e.FindingID) + len(e.InputFP) + len(e.ContextFP) + len(e.ScoreBand) + len(e.Graph.Exposed) + len(e.Graph.PrivescBucket) + len(e.Graph.ReachBucket)
		if bytes > 1<<20 {
			return sqlcgen.UpsertEnrichCacheBatchParams{}, fmt.Errorf("cacheBatchParams: cache string payload exceeds 1 MiB")
		}
		params.Ids = append(params.Ids, e.FindingID)
		params.InputFps = append(params.InputFps, e.InputFP)
		params.ContextFps = append(params.ContextFps, e.ContextFP)
		params.Bands = append(params.Bands, e.ScoreBand)
		params.EnrichedAts = append(params.EnrichedAts, e.EnrichedAt)
		params.Exposed = append(params.Exposed, e.Graph.Exposed)
		params.Privesc = append(params.Privesc, e.Graph.PrivescBucket)
		params.Reach = append(params.Reach, e.Graph.ReachBucket)
		versions, err := versionsJSON(VersionsFor(e.Key))
		if err != nil {
			return sqlcgen.UpsertEnrichCacheBatchParams{}, fmt.Errorf("cacheBatchParams: %w", err)
		}
		params.FieldVersions = append(params.FieldVersions, versions)
		params.Sources = append(params.Sources, e.Key.Source)
		params.CheckIds = append(params.CheckIds, e.Key.CheckID)
		params.FindingTypes = append(params.FindingTypes, e.Key.Type)
	}
	return params, nil
}

func (r *PGRepo) UpsertBatch(ctx context.Context, entries []Entry) error {
	params, err := cacheBatchParams(entries)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	params.LogicVersion = LogicVersion
	if err := r.q.UpsertEnrichCacheBatch(ctx, params); err != nil {
		return fmt.Errorf("UpsertBatch: %w", err)
	}
	return nil
}

// CompleteBatch publishes freshness only for this unfinished attempt. A failed
// delivery or concurrent explicit invalidation clears the token, so it cannot
// be overwritten by a later batch-wide cache write.
func (r *PGRepo) CompleteBatch(ctx context.Context, token string, entries []Entry) error {
	if !IsPendingBatch(token) {
		return fmt.Errorf("CompleteBatch: missing attempt token")
	}
	p, err := cacheBatchParams(entries)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	err = r.q.CompleteEnrichCacheBatch(ctx, sqlcgen.CompleteEnrichCacheBatchParams{Ids: p.Ids, InputFps: p.InputFps, ContextFps: p.ContextFps, Bands: p.Bands, EnrichedAts: p.EnrichedAts, Exposed: p.Exposed, Privesc: p.Privesc, Reach: p.Reach,
		FieldVersions: p.FieldVersions, Sources: p.Sources, CheckIds: p.CheckIds, FindingTypes: p.FindingTypes, PendingToken: token, LogicVersion: LogicVersion})
	if err != nil {
		return fmt.Errorf("CompleteBatch: %w", err)
	}
	return nil
}

// BeginBatch holds only short PostgreSQL row locks. It compares the full cache
// observation before marking work unfinished; no scoring or CH query occurs in
// the transaction. An insert racing a previously absent entry makes the entire
// batch retry rather than overwriting an invalidation or another completion.
func (r *PGRepo) BeginBatch(ctx context.Context, token string, expected []ExpectedEntry) error {
	if !IsPendingBatch(token) {
		return fmt.Errorf("BeginBatch: invalid token")
	}
	if len(expected) > 128 {
		return fmt.Errorf("BeginBatch: at most 128 entries")
	}
	if len(expected) == 0 {
		return nil
	}
	entries := make([]Entry, len(expected))
	want := make(map[string]ExpectedEntry, len(expected))
	var existing []string
	for i, e := range expected {
		if e.FindingID == "" || want[e.FindingID].FindingID != "" {
			return fmt.Errorf("BeginBatch: empty or duplicate ID")
		}
		want[e.FindingID] = e
		entries[i] = e.Entry
		entries[i].FindingID = e.FindingID
		if !e.Exists {
			entries[i].EnrichedAt = time.Unix(0, 0).UTC()
		}
		if e.Exists {
			existing = append(existing, e.FindingID)
		}
	}
	p, err := cacheBatchParams(entries)
	if err != nil {
		return err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("BeginBatch: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // Commit or rollback owns the transaction.
	q := sqlcgen.New(tx)
	locked, err := q.LockEnrichCacheBatch(ctx, p.Ids)
	if err != nil {
		return fmt.Errorf("BeginBatch: lock: %w", err)
	}
	found := make(map[string]bool, len(locked))
	for _, v := range locked {
		e := want[v.FindingID]
		found[v.FindingID] = true
		got := Entry{FindingID: v.FindingID, InputFP: v.InputFp, ContextFP: v.ContextFp, ScoreBand: v.ScoreBand, EnrichedAt: v.EnrichedAt, Graph: GraphContext{Exposed: v.GraphExposed, PrivescBucket: v.GraphPrivesc, ReachBucket: v.GraphReach}}
		if !e.Exists || !sameCacheObservation(e.Entry, got) {
			return ErrBatchChanged
		}
	}
	for _, e := range expected {
		if e.Exists && !found[e.FindingID] {
			return ErrBatchChanged
		}
	}
	ids, err := q.BeginEnrichCacheBatch(ctx, sqlcgen.BeginEnrichCacheBatchParams{Ids: p.Ids, PendingToken: token, ContextFps: p.ContextFps, Bands: p.Bands, EnrichedAts: p.EnrichedAts, Exposed: p.Exposed, Privesc: p.Privesc, Reach: p.Reach, ExistingIds: existing})
	if err != nil {
		return fmt.Errorf("BeginBatch: mark: %w", err)
	}
	if len(ids) != len(expected) {
		return ErrBatchChanged
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("BeginBatch: commit: %w", err)
	}
	return nil
}

func sameCacheObservation(a, b Entry) bool {
	return a.FindingID == b.FindingID && a.InputFP == b.InputFP && a.ContextFP == b.ContextFP && a.ScoreBand == b.ScoreBand && a.EnrichedAt.Equal(b.EnrichedAt) && a.Graph == b.Graph
}
