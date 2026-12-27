package enrichcache

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// bumpRow is one bump as the stale queries read it (jsonb_to_recordset).
type bumpRow struct {
	Field    string   `json:"field"`
	Version  int      `json:"version"`
	Baseline bool     `json:"baseline"`
	Every    bool     `json:"every"`
	Sources  []string `json:"sources"`
	CheckIDs []string `json:"check_ids"`
	Types    []string `json:"types"`
}

// bumpsJSON is every bump of the fields include selects, the @bumps of the
// stale queries: SQL picks a row's version of each field as the newest bump
// whose scope matches its key, the rule FieldLogic.VersionFor applies.
func bumpsJSON(include func(FieldLogic) bool) ([]byte, error) {
	rows := []bumpRow{}
	for _, l := range Fields {
		if !include(l) {
			continue
		}
		for _, b := range l.Bumps {
			rows = append(rows, bumpRow{
				Field: string(l.Field), Version: b.Version, Baseline: l.Baseline, Every: b.Scope.All,
				Sources: nonNil(b.Scope.Sources), CheckIDs: nonNil(b.Scope.CheckIDs), Types: nonNil(b.Scope.Types),
			})
		}
	}
	out, err := json.Marshal(rows)
	if err != nil {
		return nil, fmt.Errorf("bumpsJSON: %w", err)
	}
	return out, nil
}

// nonNil keeps an empty list an empty array: a JSON null would make
// "= ANY(list)" unknown rather than false.
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func backfilled(f Field) func(FieldLogic) bool {
	return func(l FieldLogic) bool { return l.Field == f && l.Backfill != nil }
}

func versionsJSON(v Versions) ([]byte, error) {
	out, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("versionsJSON: %w", err)
	}
	return out, nil
}

func parseVersions(raw []byte) (Versions, error) {
	v := Versions{}
	if len(raw) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("parseVersions: %w", err)
	}
	return v, nil
}

// StoredLogic reads the logic one finding's stored verdict was computed
// under and the key it is matched on; ErrNotFound when none is stored.
func (r *PGRepo) StoredLogic(ctx context.Context, findingID string) (Stored, Key, error) {
	row, err := r.q.GetEnrichLogicVersion(ctx, findingID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, Key{}, ErrNotFound
	}
	if err != nil {
		return Stored{}, Key{}, fmt.Errorf("StoredLogic: %w", err)
	}
	v, err := parseVersions(row.FieldVersions)
	if err != nil {
		return Stored{}, Key{}, fmt.Errorf("StoredLogic: %w", err)
	}
	return Stored{Legacy: row.LogicVersion, Versions: v}, Key{Source: row.Source, CheckID: row.CheckID, Type: row.FindingType}, nil
}

// CountStaleLogic counts the cached entries of open findings whose stored
// verdict a re-score must recompute: another global LogicVersion, or a
// re-scored field's version other than the one its key is computed under.
func (r *PGRepo) CountStaleLogic(ctx context.Context) (int, error) {
	bumps, err := bumpsJSON(verdict)
	if err != nil {
		return 0, err
	}
	n, err := r.q.CountStaleLogicEnrichCache(ctx, sqlcgen.CountStaleLogicEnrichCacheParams{LogicVersion: LogicVersion, Bumps: bumps})
	if err != nil {
		return 0, fmt.Errorf("CountStaleLogic: %w", err)
	}
	return int(n), nil
}

// StaleLogicIDs lists, in id order after afterID, up to limit of the ids
// CountStaleLogic counts; a non-empty band keeps only that stored score band.
func (r *PGRepo) StaleLogicIDs(ctx context.Context, band, afterID string, limit int) ([]string, error) {
	bumps, err := bumpsJSON(verdict)
	if err != nil {
		return nil, err
	}
	ids, err := r.q.ListStaleLogicEnrichCache(ctx, sqlcgen.ListStaleLogicEnrichCacheParams{
		LogicVersion: LogicVersion, Bumps: bumps, AfterID: afterID, Band: band, Lim: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("StaleLogicIDs: %w", err)
	}
	return ids, nil
}

// CountBackfill counts the cached entries of open findings a backfill of f
// has still to fill.
func (r *PGRepo) CountBackfill(ctx context.Context, f Field) (int, error) {
	bumps, err := bumpsJSON(backfilled(f))
	if err != nil {
		return 0, err
	}
	n, err := r.q.CountBackfillEnrichCache(ctx, sqlcgen.CountBackfillEnrichCacheParams{LogicVersion: LogicVersion, Bumps: bumps})
	if err != nil {
		return 0, fmt.Errorf("CountBackfill: %w", err)
	}
	return int(n), nil
}

// BackfillIDs lists, in id order after afterID, up to limit of the ids
// CountBackfill counts.
func (r *PGRepo) BackfillIDs(ctx context.Context, f Field, afterID string, limit int) ([]string, error) {
	bumps, err := bumpsJSON(backfilled(f))
	if err != nil {
		return nil, err
	}
	ids, err := r.q.ListBackfillEnrichCache(ctx, sqlcgen.ListBackfillEnrichCacheParams{
		LogicVersion: LogicVersion, Bumps: bumps, AfterID: afterID, Lim: int32(limit),
	})
	if err != nil {
		return nil, fmt.Errorf("BackfillIDs: %w", err)
	}
	return ids, nil
}

// MarkBackfilled records that a backfill filled f at version for findingIDs.
func (r *PGRepo) MarkBackfilled(ctx context.Context, f Field, version int, findingIDs []string) error {
	if len(findingIDs) == 0 {
		return nil
	}
	baseline, err := versionsJSON(baselineVersions())
	if err != nil {
		return err
	}
	_, err = r.q.MarkBackfilledEnrichCache(ctx, sqlcgen.MarkBackfilledEnrichCacheParams{
		Baseline: baseline, Field: string(f), Version: int32(version), FindingIds: findingIDs, LogicVersion: LogicVersion,
	})
	if err != nil {
		return fmt.Errorf("MarkBackfilled: %w", err)
	}
	return nil
}

// RecordKey stores the key of a row written before keys were, whose verdict
// the change gate just found current under inputFP (see RecordEnrichCacheKey).
func (r *PGRepo) RecordKey(ctx context.Context, findingID string, k Key, inputFP string) error {
	baseline, err := versionsJSON(baselineVersions())
	if err != nil {
		return err
	}
	verdicts := Versions{}
	for f, v := range VersionsFor(k) {
		if l, _ := Logic(f); verdict(l) {
			verdicts[f] = v
		}
	}
	current, err := versionsJSON(verdicts)
	if err != nil {
		return err
	}
	_, err = r.q.RecordEnrichCacheKey(ctx, sqlcgen.RecordEnrichCacheKeyParams{
		Source: k.Source, CheckID: k.CheckID, FindingType: k.Type, Baseline: baseline, Verdict: current,
		FindingID: findingID, InputFp: inputFP, LogicVersion: LogicVersion,
	})
	if err != nil {
		return fmt.Errorf("RecordKey: %w", err)
	}
	return nil
}
