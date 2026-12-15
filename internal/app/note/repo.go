package note

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// PGRepo implements Repo on Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// InsertIfRoom takes a per-subject advisory lock for the transaction, so
// concurrent adds on one subject count and insert one at a time. Without it,
// READ COMMITTED lets every concurrent insert see the same count. An agent's
// note first takes the agent-notes lock, and a claim the claims lock, for the
// same reason across subjects; no row is both, so the lock orders cannot deadlock.
func (r *PGRepo) InsertIfRoom(ctx context.Context, n Note, now time.Time, caps Caps) (Note, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	if n.AuthorKind == AuthorAgent {
		if err := q.LockAgentNotes(ctx); err != nil {
			return Note{}, fmt.Errorf("InsertIfRoom: agent lock: %w", err)
		}
		active, err := q.CountActiveAgentNotes(ctx, now)
		if err != nil {
			return Note{}, fmt.Errorf("InsertIfRoom: count agent notes: %w", err)
		}
		if active >= int64(caps.AgentNotes) {
			return Note{}, ErrTooManyAgentNotes
		}
	}
	perSubject := caps.PerSubject
	if n.IsClaim() {
		perSubject = caps.PerSubjectClaims
		if err := q.LockClaims(ctx); err != nil {
			return Note{}, fmt.Errorf("InsertIfRoom: claims lock: %w", err)
		}
		active, err := q.CountActiveClaims(ctx, now)
		if err != nil {
			return Note{}, fmt.Errorf("InsertIfRoom: count claims: %w", err)
		}
		if active >= int64(caps.Claims) {
			return Note{}, ErrTooManyClaims
		}
	}
	if err := q.LockNoteSubject(ctx, sqlcgen.LockNoteSubjectParams{SubjectKind: n.SubjectKind, SubjectID: n.SubjectID}); err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: lock: %w", err)
	}
	value, audience := []byte(n.Value), n.Audience
	if len(value) == 0 {
		value = []byte("{}")
	}
	if audience == nil {
		audience = []string{}
	}
	row, err := q.InsertNoteIfRoom(ctx, sqlcgen.InsertNoteIfRoomParams{
		SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Body: n.Body,
		Author: n.Author, AuthorKind: n.AuthorKind, Status: n.Status,
		ExpiresAt: n.ExpiresAt, Now: now, MaxActive: int64(perSubject), IsClaim: n.IsClaim(),
		Relation: n.Relation, Value: value, Audience: audience,
		VerifyBy:    pgtype.Timestamptz{Time: n.VerifyBy, Valid: !n.VerifyBy.IsZero()},
		ContentHash: n.ContentHash,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if n.IsClaim() {
				return Note{}, ErrTooManyClaims
			}
			return Note{}, ErrTooManyNotes
		}
		return Note{}, fmt.Errorf("InsertIfRoom: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Note{}, fmt.Errorf("InsertIfRoom: commit: %w", err)
	}
	return toNote(row), nil
}

func (r *PGRepo) ListActive(ctx context.Context, kind, subjectID string, now time.Time) ([]Note, error) {
	rows, err := r.q.ListActiveNotes(ctx, sqlcgen.ListActiveNotesParams{
		SubjectKind: kind, SubjectID: subjectID, ExpiresAt: now,
	})
	if err != nil {
		return nil, fmt.Errorf("ListActive: %w", err)
	}
	return toNotes(rows), nil
}

// ListByRelation lists unexpired rows of one relation, newest first, at most
// limit; an empty kind or subjectID matches any.
func (r *PGRepo) ListByRelation(ctx context.Context, relation, kind, subjectID string, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.ListActiveByRelation(ctx, sqlcgen.ListActiveByRelationParams{
		Relation: relation, SubjectKind: kind, SubjectID: subjectID, Now: now, MaxRows: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("ListByRelation: %w", err)
	}
	return toNotes(rows), nil
}

// ListClaims returns the unexpired claims (every relation but note) on the subjects.
func (r *PGRepo) ListClaims(ctx context.Context, subjects []Subject, now time.Time) ([]Note, error) {
	kinds, ids := make([]string, len(subjects)), make([]string, len(subjects))
	for i, s := range subjects {
		kinds[i], ids[i] = s.Kind, s.ID
	}
	// The two ANY filters use notes_subject_idx and may return a kind/id pair
	// that was not asked for (an asset id equal to an account id); drop those.
	rows, err := r.q.ListActiveClaimsForSubjects(ctx, sqlcgen.ListActiveClaimsForSubjectsParams{Now: now, Kinds: kinds, Ids: ids})
	if err != nil {
		return nil, fmt.Errorf("ListClaims: %w", err)
	}
	var out []Note
	for _, row := range rows {
		if slices.Contains(subjects, Subject{Kind: row.SubjectKind, ID: row.SubjectID}) {
			out = append(out, toNote(row))
		}
	}
	return out, nil
}

// ListClaimsPage returns up to limit unexpired claims of any relation, newest
// first, after the cursor when one is given. An empty kind or subjectID matches any.
func (r *PGRepo) ListClaimsPage(ctx context.Context, kind, subjectID string, now time.Time, after *PageCursor, limit int) ([]Note, error) {
	p := sqlcgen.ListActiveClaimsPageParams{SubjectKind: kind, SubjectID: subjectID, Now: now, MaxRows: int32(limit)}
	if after != nil {
		p.CursorTs = pgtype.Timestamptz{Time: after.CreatedAt, Valid: true}
		if err := p.CursorID.Scan(after.ID); err != nil {
			return nil, fmt.Errorf("ListClaimsPage: %w", ErrInvalidCursor)
		}
	}
	rows, err := r.q.ListActiveClaimsPage(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("ListClaimsPage: %w", err)
	}
	return toNotes(rows), nil
}

// SearchClaims returns up to limit unexpired claims matching the filter, newest first.
func (r *PGRepo) SearchClaims(ctx context.Context, f ClaimFilter, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.SearchActiveClaims(ctx, sqlcgen.SearchActiveClaimsParams{
		Relations: nonNil(f.Relations), SubjectKinds: nonNil(f.SubjectKinds), SubjectID: f.SubjectID,
		SearchText: f.Text, Now: now, MaxRows: int32(limit),
		Scoped: f.Scoped, AudienceAny: nonNil(f.AudienceAny), ScopeAccounts: nonNil(f.ScopeAccounts),
	})
	if err != nil {
		return nil, fmt.Errorf("SearchClaims: %w", err)
	}
	return toNotes(rows), nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// ListRecheckClaims returns up to limit unexpired asset claims of a checked
// relation, never-checked first and then least recently checked, leaving out
// any checked at or after runStarted.
func (r *PGRepo) ListRecheckClaims(ctx context.Context, runStarted, now time.Time, limit int) ([]Note, error) {
	rows, err := r.q.ListClaimsForRecheck(ctx, sqlcgen.ListClaimsForRecheckParams{
		Relations: checkedRelations, Now: now, RunStarted: runStarted, MaxRows: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("ListRecheckClaims: %w", err)
	}
	return toNotes(rows), nil
}

// Checks returns the latest recheck of each claim id that has one.
func (r *PGRepo) Checks(ctx context.Context, ids []string) (map[string]AnchorCheck, error) {
	rows, err := r.q.ListAnchorChecks(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("Checks: %w", err)
	}
	out := make(map[string]AnchorCheck, len(rows))
	for _, row := range rows {
		out[row.NoteID] = AnchorCheck{
			NoteID: row.NoteID, State: row.State, Reason: row.Reason,
			CheckedAt: row.CheckedAt, ChangedAt: row.ChangedAt.Time,
		}
	}
	return out, nil
}

// SaveCheck stores a claim's latest recheck, replacing the previous one.
func (r *PGRepo) SaveCheck(ctx context.Context, c AnchorCheck) error {
	err := r.q.UpsertAnchorCheck(ctx, sqlcgen.UpsertAnchorCheckParams{
		NoteID: c.NoteID, State: c.State, Reason: c.Reason, CheckedAt: c.CheckedAt,
		ChangedAt: pgtype.Timestamptz{Time: c.ChangedAt, Valid: !c.ChangedAt.IsZero()},
	})
	if err != nil {
		return fmt.Errorf("SaveCheck: %w", err)
	}
	return nil
}

func (r *PGRepo) Get(ctx context.Context, id string) (Note, error) {
	row, err := r.q.GetNote(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Note{}, ErrNotFound
		}
		return Note{}, fmt.Errorf("Get: %w", err)
	}
	return toNote(row), nil
}

func (r *PGRepo) Confirm(ctx context.Context, id, by string, now time.Time) (Note, error) {
	row, err := r.q.ConfirmNote(ctx, sqlcgen.ConfirmNoteParams{ID: id, ConfirmedBy: by, Now: now})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Note{}, ErrNotFound
		}
		return Note{}, fmt.Errorf("Confirm: %w", err)
	}
	return toNote(row), nil
}

func (r *PGRepo) Delete(ctx context.Context, id string) error {
	n, err := r.q.DeleteNote(ctx, id)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteExpired removes every note that expired by now.
func (r *PGRepo) DeleteExpired(ctx context.Context, now time.Time) (int64, error) {
	n, err := r.q.DeleteExpiredNotes(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("DeleteExpired: %w", err)
	}
	return n, nil
}

// insertAudit appends to the shared audit trail. Same table and column order as
// respond's decision trail — one table, one shape.
const insertAudit = `INSERT INTO audit_events (id, ts, actor, action, target_type, target_id, details)`

const auditWriteTimeout = 5 * time.Second

// CHAuditRepo persists note audit events in ClickHouse. Note state lives in
// Postgres; the audit trail lives with every other audit row.
type CHAuditRepo struct {
	ch *db.CH
}

func NewCHAuditRepo(ch *db.CH) *CHAuditRepo { return &CHAuditRepo{ch: ch} }

// RecordAudit appends one audit event.
func (r *CHAuditRepo) RecordAudit(ctx context.Context, e AuditEvent) error {
	id := dbutil.DeterministicID(e.TargetID, e.Action, e.Actor, e.TS.Format(time.RFC3339Nano), e.Details)

	// Bounded independently of the caller: the state change is already committed
	// to Postgres, so a cancelled request must not drop the audit row.
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()

	err := r.ch.Batch(writeCtx, insertAudit, func(b driver.Batch) error {
		return b.Append(id, e.TS, e.Actor, e.Action, e.TargetType, e.TargetID, e.Details)
	})
	if err != nil {
		return fmt.Errorf("RecordAudit: %w", err)
	}
	return nil
}

func toNotes(rows []sqlcgen.Note) []Note {
	out := make([]Note, len(rows))
	for i, row := range rows {
		out[i] = toNote(row)
	}
	return out
}

func toNote(row sqlcgen.Note) Note {
	return Note{
		Relation: row.Relation, Value: row.Value, Audience: row.Audience,
		// NULL verify_by = none → zero time.
		VerifyBy: row.VerifyBy.Time, ContentHash: row.ContentHash,
		ID: row.ID, SubjectKind: row.SubjectKind, SubjectID: row.SubjectID, Body: row.Body,
		Author: row.Author, AuthorKind: row.AuthorKind, Status: row.Status,
		CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
		ConfirmedBy: row.ConfirmedBy,
		// NULL confirmed_at = never confirmed → zero time.
		ConfirmedAt: row.ConfirmedAt.Time,
	}
}
