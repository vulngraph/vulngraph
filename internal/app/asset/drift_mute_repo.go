package asset

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// DriftMuteRepo stores drift mute rules in Postgres.
type DriftMuteRepo struct {
	q *sqlcgen.Queries
}

// NewDriftMuteRepo constructs a DriftMuteRepo over a pool or transaction.
func NewDriftMuteRepo(db sqlcgen.DBTX) *DriftMuteRepo { return &DriftMuteRepo{q: sqlcgen.New(db)} }

func (r *DriftMuteRepo) ListDriftMutes(ctx context.Context) ([]DriftMute, error) {
	rows, err := r.q.ListDriftMutes(ctx)
	if err != nil {
		return nil, fmt.Errorf("ListDriftMutes: %w", err)
	}
	out := make([]DriftMute, 0, len(rows))
	for _, row := range rows {
		out = append(out, toDriftMute(row))
	}
	return out, nil
}

func (r *DriftMuteRepo) CountDriftMutes(ctx context.Context) (int, error) {
	n, err := r.q.CountDriftMutes(ctx)
	if err != nil {
		return 0, fmt.Errorf("CountDriftMutes: %w", err)
	}
	return int(n), nil
}

func (r *DriftMuteRepo) CreateDriftMute(ctx context.Context, m DriftMute) (DriftMute, error) {
	var expires pgtype.Timestamptz
	if m.ExpiresAt != nil {
		expires = pgtype.Timestamptz{Time: *m.ExpiresAt, Valid: true}
	}
	row, err := r.q.CreateDriftMute(ctx, sqlcgen.CreateDriftMuteParams{
		Kind: string(m.Kind), AssetType: m.AssetType, Provider: m.Provider, AccountID: m.AccountID,
		Region: m.Region, NamePattern: m.NamePattern, Reason: m.Reason, CreatedBy: m.CreatedBy, ExpiresAt: expires,
	})
	if err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute: %w", err)
	}
	return toDriftMute(row), nil
}

// DeleteDriftMute removes a rule; an id that is not a UUID names no rule.
func (r *DriftMuteRepo) DeleteDriftMute(ctx context.Context, id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return ErrDriftMuteNotFound
	}
	n, err := r.q.DeleteDriftMute(ctx, id)
	if err != nil {
		return fmt.Errorf("DeleteDriftMute: %w", err)
	}
	if n == 0 {
		return ErrDriftMuteNotFound
	}
	return nil
}

func toDriftMute(row sqlcgen.DriftMute) DriftMute {
	m := DriftMute{
		ID: row.ID, Kind: DriftKind(row.Kind), AssetType: row.AssetType, Provider: row.Provider,
		AccountID: row.AccountID, Region: row.Region, NamePattern: row.NamePattern, Reason: row.Reason,
		CreatedBy: row.CreatedBy, CreatedAt: row.CreatedAt,
	}
	if row.ExpiresAt.Valid {
		t := row.ExpiresAt.Time
		m.ExpiresAt = &t
	}
	return m
}
