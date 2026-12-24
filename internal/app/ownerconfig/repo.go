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
	q *sqlcgen.Queries
}

func NewPGRepo(pool *pgxpool.Pool) *PGRepo { return &PGRepo{q: sqlcgen.New(pool)} }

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

// Put replaces the configuration and returns it as stored.
func (r *PGRepo) Put(ctx context.Context, s Settings) (Settings, error) {
	rows := make([]aliasRow, len(s.Aliases))
	for i, g := range s.Aliases {
		rows[i] = aliasRow{Canonical: g.Canonical, Aliases: g.Aliases}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return Settings{}, fmt.Errorf("Put: %w", err)
	}
	keys := s.TagKeys
	if keys == nil {
		keys = []string{}
	}
	row, err := r.q.PutOwnerSettings(ctx, sqlcgen.PutOwnerSettingsParams{TagKeys: keys, Aliases: raw, UpdatedBy: s.UpdatedBy})
	if err != nil {
		return Settings{}, fmt.Errorf("Put: %w", err)
	}
	return decode(row.TagKeys, row.Aliases, row.UpdatedBy, row.UpdatedAt)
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
