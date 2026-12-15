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

// Insert stores rec as the next revision of its name and clears the flags of
// the older ones, in one transaction under a lock, so the cap on skills holds
// under concurrent installs. ErrTooManySkills when rec would be skill number
// MaxEstateSkills+1.
func (r *PGRepo) Insert(ctx context.Context, rec Record) (Record, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Record{}, fmt.Errorf("Insert: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after a successful commit

	q := r.q.WithTx(tx)
	if err := q.LockSkills(ctx); err != nil {
		return Record{}, fmt.Errorf("Insert: lock: %w", err)
	}
	latest, err := q.LatestSkill(ctx, rec.Name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Record{}, fmt.Errorf("Insert: latest: %w", err)
	}
	if err != nil || latest.DeletedAt.Valid {
		n, err := q.CountLiveSkills(ctx)
		if err != nil {
			return Record{}, fmt.Errorf("Insert: count: %w", err)
		}
		if n >= MaxEstateSkills {
			return Record{}, ErrTooManySkills
		}
	}
	rev, err := q.NextSkillRevision(ctx, rec.Name)
	if err != nil {
		return Record{}, fmt.Errorf("Insert: revision: %w", err)
	}
	if err := q.ClearSkillFlags(ctx, rec.Name); err != nil {
		return Record{}, fmt.Errorf("Insert: clear flags: %w", err)
	}
	row, err := q.InsertSkill(ctx, sqlcgen.InsertSkillParams{
		Name: rec.Name, Revision: rev, Version: rec.Version, Digest: rec.Digest, Content: rec.Content,
		InstalledBy: rec.InstalledBy, Enabled: rec.Enabled, Required: rec.Required,
	})
	if err != nil {
		return Record{}, fmt.Errorf("Insert: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Record{}, fmt.Errorf("Insert: commit: %w", err)
	}
	return toRecord(row), nil
}

// SetFlags changes the flags of the latest revision; a nil flag is left as it is.
func (r *PGRepo) SetFlags(ctx context.Context, name string, enabled, required *bool) (Record, error) {
	row, err := r.q.SetSkillFlags(ctx, sqlcgen.SetSkillFlagsParams{Name: name, Enabled: toBool(enabled), Required: toBool(required)})
	if errors.Is(err, pgx.ErrNoRows) {
		return Record{}, ErrNotFound
	}
	if err != nil {
		return Record{}, fmt.Errorf("SetFlags: %w", err)
	}
	return toRecord(row), nil
}

// Delete marks every revision of the skill deleted and keeps the text.
func (r *PGRepo) Delete(ctx context.Context, name string) error {
	n, err := r.q.DeleteSkill(ctx, name)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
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
