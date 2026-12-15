package skill

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRepo stores estate skills in Postgres.
type PGRepo struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{pool: pool, q: sqlcgen.New(pool)} }

// Latest returns the latest revision of every skill that is not deleted.
func (r *PGRepo) Latest(ctx context.Context) ([]Record, error) {
	rows, err := r.q.LatestSkills(ctx)
	if err != nil {
		return nil, fmt.Errorf("Latest: %w", err)
	}
	return toRecords(rows), nil
}

// Get returns the latest revision of one skill (ErrNotFound if absent or deleted).
func (r *PGRepo) Get(ctx context.Context, name string) (Record, error) {
	row, err := r.q.LatestSkill(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("Get: %w", err)
	}
	if row.DeletedAt.Valid {
		return Record{}, ErrNotFound
	}
	return toRecord(row), nil
}

// Versions returns up to MaxVersionsShown revisions of one skill, newest first.
func (r *PGRepo) Versions(ctx context.Context, name string) ([]Record, error) {
	rows, err := r.q.SkillVersions(ctx, sqlcgen.SkillVersionsParams{Name: name, MaxRows: int32(MaxVersionsShown)})
	if err != nil {
		return nil, fmt.Errorf("Versions: %w", err)
	}
	return toRecords(rows), nil
}

// Install stores rec as the next revision of its name, in one transaction under
// a lock, so the cap on skills and the checks below hold under concurrent
// installs. expected is the digest of the revision the caller reviewed ("" for
// a skill it saw as new). The latest revision is re-read under the lock:
// when its digest is not expected, or the skill exists though expected is
// empty, the result is ErrStale. Content equal to the installed revision
// changes nothing. An update takes the enabled and required flags of the row
// just read, and clears them on the older revisions. ErrTooManySkills when rec
// would be skill number MaxEstateSkills+1.
func (r *PGRepo) Install(ctx context.Context, rec Record, expected string) (InstallResult, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return InstallResult{}, fmt.Errorf("Install: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	if err := q.LockSkills(ctx); err != nil {
		return InstallResult{}, fmt.Errorf("Install: lock: %w", err)
	}
	latest, err := q.LatestSkill(ctx, rec.Name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return InstallResult{}, fmt.Errorf("Install: latest: %w", err)
	}
	live := err == nil && !latest.DeletedAt.Valid
	var previous *Record
	switch {
	case live && latest.Digest != expected, !live && expected != "":
		return InstallResult{}, ErrStale
	case live:
		p := toRecord(latest)
		if p.Digest == rec.Digest {
			return InstallResult{Record: p}, nil
		}
		previous = &p
		rec.Enabled, rec.Required = p.Enabled, p.Required
	default:
		n, err := q.CountLiveSkills(ctx)
		if err != nil {
			return InstallResult{}, fmt.Errorf("Install: count: %w", err)
		}
		if n >= MaxEstateSkills {
			return InstallResult{}, ErrTooManySkills
		}
	}
	rev, err := q.NextSkillRevision(ctx, rec.Name)
	if err != nil {
		return InstallResult{}, fmt.Errorf("Install: revision: %w", err)
	}
	if err := q.ClearSkillFlags(ctx, rec.Name); err != nil {
		return InstallResult{}, fmt.Errorf("Install: clear flags: %w", err)
	}
	row, err := q.InsertSkill(ctx, sqlcgen.InsertSkillParams{
		Name: rec.Name, Revision: rev, Version: rec.Version, Digest: rec.Digest, Content: rec.Content,
		InstalledBy: rec.InstalledBy, Enabled: rec.Enabled, Required: rec.Required,
	})
	if err != nil {
		return InstallResult{}, fmt.Errorf("Install: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return InstallResult{}, fmt.Errorf("Install: commit: %w", err)
	}
	return InstallResult{Record: toRecord(row), Previous: previous, Changed: true}, nil
}

// SetFlags changes the flags of the latest revision under the same lock as an
// install; a nil flag is left as it is. A non-empty expected is the digest the
// caller reviewed: another digest is ErrStale, decided in the same statement
// as the change.
func (r *PGRepo) SetFlags(ctx context.Context, name string, enabled, required *bool, expected string) (Record, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Record{}, fmt.Errorf("SetFlags: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := r.q.WithTx(tx)
	if err := q.LockSkills(ctx); err != nil {
		return Record{}, fmt.Errorf("SetFlags: lock: %w", err)
	}
	latest, err := q.LatestSkill(ctx, name)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && latest.DeletedAt.Valid) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("SetFlags: latest: %w", err)
	}
	row, err := q.SetSkillFlags(ctx, sqlcgen.SetSkillFlagsParams{
		Name: name, Enabled: toBool(enabled), Required: toBool(required), Expected: toText(expected),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, ErrStale
	}
	if err != nil {
		return Record{}, fmt.Errorf("SetFlags: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Record{}, fmt.Errorf("SetFlags: commit: %w", err)
	}
	return toRecord(row), nil
}

// Delete marks every revision of the skill deleted and keeps the text, under
// the same lock as an install.
func (r *PGRepo) Delete(ctx context.Context, name string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("Delete: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	q := r.q.WithTx(tx)
	if err := q.LockSkills(ctx); err != nil {
		return fmt.Errorf("Delete: lock: %w", err)
	}
	n, err := q.DeleteSkill(ctx, name)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("Delete: commit: %w", err)
	}
	return nil
}

func toText(s string) pgtype.Text {
	if s == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: s, Valid: true}
}

func toBool(b *bool) pgtype.Bool {
	if b == nil {
		return pgtype.Bool{}
	}
	return pgtype.Bool{Bool: *b, Valid: true}
}

func toRecords(rows []sqlcgen.Skill) []Record {
	out := make([]Record, len(rows))
	for i, row := range rows {
		out[i] = toRecord(row)
	}
	return out
}

func toRecord(row sqlcgen.Skill) Record {
	return Record{
		ID: row.ID, Name: row.Name, Revision: int(row.Revision), Version: row.Version, Digest: row.Digest,
		Content: row.Content, InstalledBy: row.InstalledBy, InstalledAt: row.InstalledAt,
		Enabled: row.Enabled, Required: row.Required,
	}
}
