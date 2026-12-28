package reasoncache

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

type PGRepo struct {
	q    *sqlcgen.Queries
	pool *pgxpool.Pool
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{q: sqlcgen.New(pool), pool: pool} }

func (r *PGRepo) Get(ctx context.Context, findingID string) (Entry, error) {
	row, err := r.q.GetReasoningCache(ctx, findingID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Entry{}, ErrNotFound
	}
	if err != nil {
		return Entry{}, fmt.Errorf("Get: %w", err)
	}
	return entryFromRow(row), nil
}

// ListPending returns one window of the cached decisions awaiting a human
// governor (parked-for-approval or escalated): at most q.Limit after q.After,
// ranked by action class, then queue priority, then oldest first.
// q.ActionClass narrows the scan to a single action class server-side, ahead
// of the cap — "" means unfiltered.
func (r *PGRepo) ListPending(ctx context.Context, q PendingQuery) ([]Entry, error) {
	arg := sqlcgen.ListPendingReasoningParams{RowLimit: int32(q.Limit)}
	if q.ActionClass != "" {
		arg.ActionClass = pgtype.Text{String: q.ActionClass, Valid: true}
	}
	if a := q.After; a.FindingID != "" {
		arg.AfterFindingID = pgtype.Text{String: a.FindingID, Valid: true}
		arg.AfterClassRank = pgtype.Int2{Int16: int16(a.ClassRank), Valid: true}
		arg.AfterPriority = pgtype.Int4{Int32: int32(a.Priority), Valid: true}
		arg.AfterDecidedAt = pgtype.Timestamptz{Time: a.DecidedAt, Valid: true}
	}
	rows, err := r.q.ListPendingReasoning(ctx, arg)
	if err != nil {
		return nil, fmt.Errorf("ListPending: %w", err)
	}
	out := make([]Entry, len(rows))
	for i, row := range rows {
		out[i] = entryFromRow(row)
	}
	return out, nil
}

// ListUnprioritized returns at most limit pending decisions' finding ids
// whose queue priority was never recorded.
func (r *PGRepo) ListUnprioritized(ctx context.Context, limit int) ([]string, error) {
	ids, err := r.q.ListUnprioritizedPending(ctx, int32(limit))
	if err != nil {
		return nil, fmt.Errorf("ListUnprioritized: %w", err)
	}
	return ids, nil
}

// SetQueuePriorities records the queue priority of the given findings'
// decisions where none is recorded yet.
func (r *PGRepo) SetQueuePriorities(ctx context.Context, priorities map[string]int) error {
	if len(priorities) == 0 {
		return nil
	}
	ids := make([]string, 0, len(priorities))
	values := make([]int32, 0, len(priorities))
	for id, p := range priorities {
		ids = append(ids, id)
		values = append(values, int32(p))
	}
	if err := r.q.SetReasoningQueuePriorities(ctx, sqlcgen.SetReasoningQueuePrioritiesParams{FindingIds: ids, Priorities: values}); err != nil {
		return fmt.Errorf("SetQueuePriorities: %w", err)
	}
	return nil
}

// CountPending counts the decisions awaiting a human governor, per action
// class.
func (r *PGRepo) CountPending(ctx context.Context) (map[string]int, error) {
	rows, err := r.q.CountPendingReasoning(ctx)
	if err != nil {
		return nil, fmt.Errorf("CountPending: %w", err)
	}
	out := make(map[string]int, len(rows))
	for _, row := range rows {
		out[row.PlanActionClass] = int(row.N)
	}
	return out, nil
}

// PendingFor returns the pending decisions of the given findings, with no
// cap; a finding with none is left out.
func (r *PGRepo) PendingFor(ctx context.Context, findingIDs []string) ([]Entry, error) {
	if len(findingIDs) == 0 {
		return nil, nil
	}
	rows, err := r.q.ListPendingReasoningFor(ctx, findingIDs)
	if err != nil {
		return nil, fmt.Errorf("PendingFor: %w", err)
	}
	out := make([]Entry, len(rows))
	for i, row := range rows {
		out[i] = entryFromRow(row)
	}
	return out, nil
}

func (r *PGRepo) Upsert(ctx context.Context, e Entry) error {
	concerns := e.CoVeConcerns
	if concerns == nil {
		concerns = []string{}
	}
	err := r.q.UpsertReasoningCache(ctx, sqlcgen.UpsertReasoningCacheParams{
		FindingID:             e.FindingID,
		Fingerprint:           e.Fingerprint,
		PlanActionClass:       e.ActionClass,
		PlanSummary:           e.Summary,
		PlanRationale:         e.Rationale,
		Outcome:               e.Outcome,
		ConfidenceBand:        e.ConfidenceBand,
		ConfidenceScore:       e.ConfidenceScore,
		EffectiveN:            e.EffectiveN,
		SampleCount:           int32(e.SampleCount),
		BlastRadius:           int32(e.BlastRadius),
		BlastRadiusKnown:      e.BlastRadiusKnown,
		BlastRadiusLowerBound: e.BlastRadiusLowerBound,
		CoveConcerns:          concerns,
		DecidedAt:             e.DecidedAt,
		SafetyBand:            e.SafetyBand,
		EscalationReason:      e.EscalationReason,
		ContextFingerprint:    e.ContextFingerprint,
		LogicVersion:          cmp.Or(e.LogicVersion, LogicVersion),
		EvidenceFingerprint:   e.EvidenceFingerprint,
		ReuseFingerprint:      e.ReuseFingerprint,
		QueuePriority:         pgtype.Int4{Int32: int32(e.QueuePriority), Valid: e.QueuePriorityKnown},
	})
	if err != nil {
		return fmt.Errorf("Upsert: %w", err)
	}
	return nil
}

// ListStale returns the findings whose plan was decided under another logic
// version than LogicVersion, those awaiting a governor first, then oldest
// decision first, at most limit.
func (r *PGRepo) ListStale(ctx context.Context, limit int) ([]StalePlan, error) {
	rows, err := r.q.ListStaleReasoning(ctx, sqlcgen.ListStaleReasoningParams{LogicVersion: LogicVersion, Limit: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("ListStale: %w", err)
	}
	out := make([]StalePlan, len(rows))
	for i, row := range rows {
		out[i] = StalePlan{FindingID: row.FindingID, Pending: row.Pending}
	}
	return out, nil
}

// DeleteForFindings removes cache entries for the given finding IDs, forcing
// a cache miss on the next Decide. Raw pool query (like enrichcache's
// equivalent) rather than sqlc, for a variadic-length delete that doesn't
// warrant a codegen round-trip.
func (r *PGRepo) DeleteForFindings(ctx context.Context, findingIDs []string) error {
	if len(findingIDs) == 0 {
		return nil
	}
	_, err := r.pool.Exec(ctx,
		`DELETE FROM reasoning_cache WHERE finding_id = ANY($1::text[])`,
		findingIDs,
	)
	if err != nil {
		return fmt.Errorf("DeleteForFindings: %w", err)
	}
	return nil
}

// PurgeAll deletes every reasoning-cache entry, unconditionally — the
// reconciliation lever for a LogicVersion bump (see LogicVersion's doc
// comment and Service.InvalidateAll). Returns the number of rows removed.
func (r *PGRepo) PurgeAll(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `DELETE FROM reasoning_cache`)
	if err != nil {
		return 0, fmt.Errorf("PurgeAll: %w", err)
	}
	return tag.RowsAffected(), nil
}

func entryFromRow(row sqlcgen.ReasoningCache) Entry {
	return Entry{
		FindingID:             row.FindingID,
		Fingerprint:           row.Fingerprint,
		ContextFingerprint:    row.ContextFingerprint,
		EvidenceFingerprint:   row.EvidenceFingerprint,
		ReuseFingerprint:      row.ReuseFingerprint,
		ActionClass:           row.PlanActionClass,
		Summary:               row.PlanSummary,
		Rationale:             row.PlanRationale,
		Outcome:               row.Outcome,
		ConfidenceBand:        row.ConfidenceBand,
		ConfidenceScore:       row.ConfidenceScore,
		EffectiveN:            row.EffectiveN,
		SampleCount:           int(row.SampleCount),
		BlastRadius:           int(row.BlastRadius),
		BlastRadiusKnown:      row.BlastRadiusKnown,
		BlastRadiusLowerBound: row.BlastRadiusLowerBound,
		CoVeConcerns:          row.CoveConcerns,
		SafetyBand:            row.SafetyBand,
		DecidedAt:             row.DecidedAt,
		EscalationReason:      row.EscalationReason,
		LogicVersion:          row.LogicVersion,
		QueuePriority:         int(row.QueuePriority.Int32),
		QueuePriorityKnown:    row.QueuePriority.Valid,
		scanClassRank:         int(row.ScanClassRank),
	}
}
