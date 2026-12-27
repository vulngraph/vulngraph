package asset

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// driftMuteDB is what DriftMuteRepo needs of a pool: queries, and a
// transaction for the capped insert. *pgxpool.Pool satisfies it.
type driftMuteDB interface {
	sqlcgen.DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// DriftMuteRepo stores drift mute rules in Postgres.
type DriftMuteRepo struct {
	db driftMuteDB
	q  *sqlcgen.Queries
}

// NewDriftMuteRepo constructs a DriftMuteRepo over a pool.
func NewDriftMuteRepo(db driftMuteDB) *DriftMuteRepo {
	return &DriftMuteRepo{db: db, q: sqlcgen.New(db)}
}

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

// CreateDriftMute stores a rule unless maxActive unexpired rules exist
// (ErrDriftMuteLimit). The count and the insert run in one transaction under
// an advisory lock, so two concurrent creates cannot both pass the cap.
// Expired rules are deleted first, so they never count.
func (r *DriftMuteRepo) CreateDriftMute(ctx context.Context, m DriftMute, maxActive int) (_ DriftMute, err error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback(ctx)
		}
	}()
	q := r.q.WithTx(tx)
	if err := q.LockDriftMutes(ctx); err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute lock: %w", err)
	}
	if err := q.PruneExpiredDriftMutes(ctx); err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute prune: %w", err)
	}
	n, err := q.CountActiveDriftMutes(ctx)
	if err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute count: %w", err)
	}
	if n >= int64(maxActive) {
		return DriftMute{}, fmt.Errorf("%w: at most %d active", ErrDriftMuteLimit, maxActive)
	}
	row, err := q.CreateDriftMute(ctx, sqlcgen.CreateDriftMuteParams{
		Kind: string(m.Kind), AssetType: m.AssetType, Provider: m.Provider, AccountID: m.AccountID,
		Region: m.Region, Name: m.Name, NameMask: m.NameMask, NameGlob: m.NameGlob, Reason: m.Reason, CreatedBy: m.CreatedBy, ExpiresAt: m.ExpiresAt,
	})
	if err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return DriftMute{}, fmt.Errorf("CreateDriftMute commit: %w", err)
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
	return DriftMute{
		ID: row.ID, Kind: DriftKind(row.Kind), AssetType: row.AssetType, Provider: row.Provider,
		AccountID: row.AccountID, Region: row.Region, Name: row.Name, NameMask: row.NameMask, NameGlob: row.NameGlob, Reason: row.Reason,
		CreatedBy: row.CreatedBy, CreatedAt: row.CreatedAt, ExpiresAt: row.ExpiresAt,
	}
}
