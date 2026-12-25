package ownerconfig

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRepo stores the owner configuration in Postgres (owner_settings).
type PGRepo struct {
	q    *sqlcgen.Queries
	pool *pgxpool.Pool
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{q: sqlcgen.New(pool), pool: pool} }

// aliasRow is the stored JSON of one alias group.
type aliasRow struct {
	Canonical string   `json:"canonical"`
	Aliases   []string `json:"aliases"`
}

// Get returns the saved configuration, the zero Settings when none was saved.
func (r *PGRepo) Get(ctx context.Context) (Settings, error) {
	row, err := r.q.GetOwnerSettings(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("Get: %w", err)
	}
	return decode(row.TagKeys, row.Aliases, row.UpdatedBy, row.UpdatedAt)
}

// Put replaces the configuration and returns the one it replaced (the zero
// Settings when none was saved), read under the row lock of the write, and
// the configuration as stored.
func (r *PGRepo) Put(ctx context.Context, s Settings) (before, saved Settings, err error) {
	rows := make([]aliasRow, len(s.Aliases))
	for i, g := range s.Aliases {
		rows[i] = aliasRow{Canonical: g.Canonical, Aliases: g.Aliases}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return Settings{}, Settings{}, fmt.Errorf("Put: %w", err)
	}
	keys := s.TagKeys
	if keys == nil {
		keys = []string{}
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return Settings{}, Settings{}, fmt.Errorf("Put: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := r.q.WithTx(tx)
	prev, err := q.GetOwnerSettingsForUpdate(ctx)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return Settings{}, Settings{}, fmt.Errorf("Put: read previous: %w", err)
	default:
		if before, err = decode(prev.TagKeys, prev.Aliases, prev.UpdatedBy, prev.UpdatedAt); err != nil {
			return Settings{}, Settings{}, fmt.Errorf("Put: %w", err)
		}
	}
	row, err := q.PutOwnerSettings(ctx, sqlcgen.PutOwnerSettingsParams{TagKeys: keys, Aliases: raw, UpdatedBy: s.UpdatedBy})
	if err != nil {
		return Settings{}, Settings{}, fmt.Errorf("Put: %w", err)
	}
	if saved, err = decode(row.TagKeys, row.Aliases, row.UpdatedBy, row.UpdatedAt); err != nil {
		return Settings{}, Settings{}, fmt.Errorf("Put: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Settings{}, Settings{}, fmt.Errorf("Put: commit: %w", err)
	}
	return before, saved, nil
}

func decode(keys []string, raw []byte, by string, at time.Time) (Settings, error) {
	var rows []aliasRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		return Settings{}, fmt.Errorf("decode aliases: %w", err)
	}
	s := Settings{TagKeys: keys, UpdatedBy: by, UpdatedAt: at}
	for _, g := range rows {
		s.Aliases = append(s.Aliases, asset.OwnerAliasGroup{Canonical: g.Canonical, Aliases: g.Aliases})
	}
	return s, nil
}
