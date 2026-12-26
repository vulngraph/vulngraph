package graphstore

// repo_refusal.go — durable memory for a PENDING fidelity-gate refusal
// (hardening, case 4).
//
// fidelityState lives only in process memory. A worker crash between "refused"
// and "confirmed on repeat" would wipe both the refused shape and the decline
// streak, restarting minRepeatAge's clock from zero — turning a would-be
// one-sweep-late publish into a wedge that never clears if crashes recur
// faster than the repeat window.
//
// The fix persists the small refusal record — counts and a timestamp, not the
// graph — in Postgres, so LoadFromSnapshot can restore it on the next boot. It
// used to sit in a file beside the snapshot, which a replacement task (a new
// Fargate task, a pod without the PVC) never sees. Deliberately NOT gated by
// SchemaVersion: unlike the graph itself, a refusal record has no DDL or
// loading-set dependency.
//
// This must NOT be confused with the graph baseline: seedBaseline/publishedShape
// and this file's rearm are independent halves of fidelityState, restored in
// different places for different reasons — see fidelity.go's seedBaseline doc.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// PGRefusalRepo stores the pending refusal as the single graph_fidelity_refusal
// row (migration 00060).
type PGRefusalRepo struct {
	q *sqlcgen.Queries
}

func NewPGRefusalRepo(pool *pgxpool.Pool) *PGRefusalRepo {
	return &PGRefusalRepo{q: sqlcgen.New(pool)}
}

// LoadRefusal returns the pending refusal, or ok=false when none is pending.
func (r *PGRefusalRepo) LoadRefusal(ctx context.Context) (refusalRecord, bool, error) {
	row, err := r.q.GetGraphFidelityRefusal(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return refusalRecord{}, false, nil
	}
	if err != nil {
		return refusalRecord{}, false, fmt.Errorf("LoadRefusal: %w", err)
	}
	var byType map[string]int
	if err := json.Unmarshal(row.EdgesByType, &byType); err != nil {
		return refusalRecord{}, false, fmt.Errorf("LoadRefusal: edges_by_type: %w", err)
	}
	return refusalRecord{
		Shape:         fidelityShape{Assets: int(row.Assets), TotalEdges: int(row.TotalEdges), ByType: byType},
		DeclineStreak: int(row.DeclineStreak),
		RefusedUnix:   row.RefusedAt.Unix(),
		Reason:        row.Reason,
	}, true, nil
}

// SaveRefusal replaces the pending refusal with rec.
func (r *PGRefusalRepo) SaveRefusal(ctx context.Context, rec refusalRecord) error {
	for _, n := range []int{rec.Shape.Assets, rec.Shape.TotalEdges, rec.DeclineStreak} {
		if n < 0 || n > math.MaxInt32 {
			return fmt.Errorf("SaveRefusal: count %d does not fit the column", n)
		}
	}
	byType, err := json.Marshal(rec.Shape.ByType)
	if err != nil {
		return fmt.Errorf("SaveRefusal: edges_by_type: %w", err)
	}
	err = r.q.SetGraphFidelityRefusal(ctx, sqlcgen.SetGraphFidelityRefusalParams{
		Assets:        int32(rec.Shape.Assets),
		TotalEdges:    int32(rec.Shape.TotalEdges),
		EdgesByType:   byType,
		DeclineStreak: int32(rec.DeclineStreak),
		RefusedAt:     time.Unix(rec.RefusedUnix, 0).UTC(),
		Reason:        rec.Reason,
	})
	if err != nil {
		return fmt.Errorf("SaveRefusal: %w", err)
	}
	return nil
}

// ClearRefusal removes the pending refusal; a no-op when none is pending.
func (r *PGRefusalRepo) ClearRefusal(ctx context.Context) error {
	if err := r.q.ClearGraphFidelityRefusal(ctx); err != nil {
		return fmt.Errorf("ClearRefusal: %w", err)
	}
	return nil
}
