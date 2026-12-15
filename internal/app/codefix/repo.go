package codefix

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// proposalUniqueIndex makes one approved proposal cover one pull request.
const (
	proposalUniqueIndex = "code_fix_links_proposal_uq"
	uniqueViolation     = "23505"
)

// PGRepo implements Store on Postgres.
type PGRepo struct{ q *sqlcgen.Queries }

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{q: sqlcgen.New(pool)} }

func optUUID(s string) pgtype.UUID {
	var u pgtype.UUID
	if s == "" || u.Scan(s) != nil {
		return pgtype.UUID{}
	}
	return u
}

func timestamptz(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: !t.IsZero()}
}

func (r *PGRepo) InsertLink(ctx context.Context, l Link, now time.Time) (Link, error) {
	row, err := r.q.InsertCodeFixLink(ctx, sqlcgen.InsertCodeFixLinkParams{
		FindingID: l.FindingID, AssetID: l.AssetID, Repo: l.Repo, Path: l.Path, PrNumber: int32(l.Number), PrUrl: l.URL,
		Gate: l.Gate, ProposalID: optUUID(l.ProposalID), Agent: l.Agent, LinkedBy: l.LinkedBy, OutsideFiles: int32(l.OutsideFiles),
		OutsideIncomplete: l.OutsideIncomplete, BaseRef: l.BaseRef, PrCreatedAt: timestamptz(l.PRCreatedAt), PrAuthor: l.PRAuthor,
		PrState: l.State, MergeCommit: l.MergeCommit, MergedAt: timestamptz(l.MergedAt), Now: now,
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation && pgErr.ConstraintName == proposalUniqueIndex {
		return Link{}, fmt.Errorf("InsertLink: %w", ErrProposalUsed)
	}
	if err != nil {
		return Link{}, fmt.Errorf("InsertLink: %w", err)
	}
	return toLink(row), nil
}

func (r *PGRepo) CountLinks(ctx context.Context, findingID string) (int, error) {
	n, err := r.q.CountCodeFixLinksForFinding(ctx, findingID)
	if err != nil {
		return 0, fmt.Errorf("CountLinks: %w", err)
	}
	return int(n), nil
}

func (r *PGRepo) LinksForFinding(ctx context.Context, findingID string) ([]Link, error) {
	rows, err := r.q.ListCodeFixLinksForFinding(ctx, findingID)
	if err != nil {
		return nil, fmt.Errorf("LinksForFinding: %w", err)
	}
	return toLinks(rows), nil
}

func (r *PGRepo) LinksToTrack(ctx context.Context, since time.Time, limit int) ([]Link, error) {
	rows, err := r.q.ListCodeFixLinksToTrack(ctx, sqlcgen.ListCodeFixLinksToTrackParams{Since: since, Lim: int32(limit)})
	if err != nil {
		return nil, fmt.Errorf("LinksToTrack: %w", err)
	}
	return toLinks(rows), nil
}

// RecordPoll stores a poll's pull-request state. A merged link is left as it
// is: it stays merged and keeps its first merged_at.
func (r *PGRepo) RecordPoll(ctx context.Context, id, state, mergeCommit string, mergedAt, now time.Time) error {
	_, err := r.q.RecordCodeFixPoll(ctx, sqlcgen.RecordCodeFixPollParams{
		ID: id, PrState: state, MergeCommit: mergeCommit, MergedAt: timestamptz(mergedAt), Now: now,
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("RecordPoll: %w", err)
	}
	return nil
}

// StopTracking marks the links that are past since without a final result.
func (r *PGRepo) StopTracking(ctx context.Context, since time.Time, now time.Time) error {
	if _, err := r.q.StopTrackingCodeFixLinks(ctx, sqlcgen.StopTrackingCodeFixLinksParams{PollError: PollErrTrackingStopped, Since: since, Now: now}); err != nil {
		return fmt.Errorf("StopTracking: %w", err)
	}
	return nil
}

func (r *PGRepo) RecordPollMark(ctx context.Context, id, pollError string, now time.Time) error {
	if err := r.q.RecordCodeFixPollMark(ctx, sqlcgen.RecordCodeFixPollMarkParams{ID: id, PollError: pollError, Now: now}); err != nil {
		return fmt.Errorf("RecordPollMark: %w", err)
	}
	return nil
}

// RecordOutcome stores an outcome and reports whether it changed anything: a
// repeat of the same outcome, or any outcome on a fixed link, changes nothing.
func (r *PGRepo) RecordOutcome(ctx context.Context, id, outcome string, now time.Time) (bool, error) {
	_, err := r.q.RecordCodeFixOutcome(ctx, sqlcgen.RecordCodeFixOutcomeParams{ID: id, Outcome: outcome, Now: now})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("RecordOutcome: %w", err)
	}
	return true, nil
}

func toLinks(rows []sqlcgen.CodeFixLink) []Link {
	out := make([]Link, len(rows))
	for i, row := range rows {
		out[i] = toLink(row)
	}
	return out
}

func toLink(row sqlcgen.CodeFixLink) Link {
	return Link{
		ID: row.ID, FindingID: row.FindingID, AssetID: row.AssetID, Repo: row.Repo, Path: row.Path, Number: int(row.PrNumber),
		URL: row.PrUrl, Gate: row.Gate, ProposalID: uuidString(row.ProposalID), Agent: row.Agent, LinkedBy: row.LinkedBy,
		OutsideFiles: int(row.OutsideFiles), OutsideIncomplete: row.OutsideIncomplete, BaseRef: row.BaseRef, Files: row.Files, FilesComplete: row.FilesComplete,
		PRCreatedAt: row.PrCreatedAt.Time, PRAuthor: row.PrAuthor, State: row.PrState, MergeCommit: row.MergeCommit, MergedAt: row.MergedAt.Time,
		Outcome: row.Outcome, OutcomeAt: row.OutcomeAt.Time, LastPolled: row.LastPolledAt.Time, PollError: row.PollError,
		CreatedAt: row.CreatedAt,
	}
}

func uuidString(u pgtype.UUID) string {
	if !u.Valid {
		return ""
	}
	return uuid.UUID(u.Bytes).String()
}
