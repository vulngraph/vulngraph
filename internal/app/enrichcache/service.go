package enrichcache

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Repo persists enrich-cache entries and alert state. PGRepo implements it.
type Repo interface {
	GetSweepProgress(context.Context) (SweepProgress, error)
	AdvanceSweepProgress(context.Context, int64, SweepProgress) (bool, error)
	Get(ctx context.Context, findingID string) (Entry, error)
	Upsert(ctx context.Context, e Entry) error
	// InvalidateFingerprints forces the next enrich of each finding past the
	// change-gate (used by post-correlate invalidation), keeping the rest of
	// its entry.
	InvalidateFingerprints(ctx context.Context, findingIDs []string) error
	// LastFullPassVersion / SetLastFullPassVersion track the LogicVersion a full
	// corpus re-enrichment last completed for (see LogicVersion).
	LastFullPassVersion(ctx context.Context) (string, error)
	SetLastFullPassVersion(ctx context.Context, v string) error
	// CountRetrigger records a periodic pass restart for a version and
	// returns how many it has had.
	CountRetrigger(ctx context.Context, version string) (int, error)
	AlertState(ctx context.Context, findingID string) (AlertState, error)
	RecordAlert(ctx context.Context, s AlertState) error
	ClearAlertStates(ctx context.Context, findingIDs []string) error
	PruneAlertStates(ctx context.Context, olderThan time.Time) (int64, error)
	// CountStaleLogic and StaleLogicIDs count and list the open entries a
	// re-score must recompute (see StaleLogic).
	CountStaleLogic(ctx context.Context) (int, error)
	StaleLogicIDs(ctx context.Context, band, afterID string, limit int) ([]string, error)
	// CountBackfill and BackfillIDs count and list the open entries a
	// backfill of a field has still to fill; MarkBackfilled records that it
	// filled them at a version.
	CountBackfill(ctx context.Context, f Field) (int, error)
	BackfillIDs(ctx context.Context, f Field, afterID string, limit int) ([]string, error)
	MarkBackfilled(ctx context.Context, f Field, version int, findingIDs []string) error
	// StoredLogic is the logic one finding's stored verdict was computed
	// under and the key it is matched on; ErrNotFound when none is stored.
	StoredLogic(ctx context.Context, findingID string) (Stored, Key, error)
	// RecordKey stores the key of a row written before keys were, once the
	// change gate finds its verdict current.
	RecordKey(ctx context.Context, findingID string, k Key, inputFP string) error
}

// Service is the read/write seam the enrich worker depends on.
type Service struct {
	repo Repo
}

func NewService(repo Repo) *Service { return &Service{repo: repo} }

// Get returns the cached entry for a finding, or ErrNotFound.
func (s *Service) Get(ctx context.Context, findingID string) (Entry, error) {
	e, err := s.repo.Get(ctx, findingID)
	if err != nil {
		return Entry{}, fmt.Errorf("Get: %w", err)
	}
	return e, nil
}

// Put upserts the entry (keyed by finding ID).
func (s *Service) Put(ctx context.Context, e Entry) error {
	if err := s.repo.Upsert(ctx, e); err != nil {
		return fmt.Errorf("Put: %w", err)
	}
	return nil
}

// InvalidateFingerprints forces the next enrich of each finding past the
// change-gate.
func (s *Service) InvalidateFingerprints(ctx context.Context, findingIDs []string) error {
	if err := s.repo.InvalidateFingerprints(ctx, findingIDs); err != nil {
		return fmt.Errorf("InvalidateFingerprints: %w", err)
	}
	return nil
}

// AlertState returns the urgency a finding last alerted at, or ErrNotFound.
func (s *Service) AlertState(ctx context.Context, findingID string) (AlertState, error) {
	a, err := s.repo.AlertState(ctx, findingID)
	if err != nil {
		return AlertState{}, fmt.Errorf("AlertState: %w", err)
	}
	return a, nil
}

// RecordAlert stores the urgency a finding just alerted at.
func (s *Service) RecordAlert(ctx context.Context, a AlertState) error {
	if err := s.repo.RecordAlert(ctx, a); err != nil {
		return fmt.Errorf("RecordAlert: %w", err)
	}
	return nil
}

// FindingsResolved ends the alert episode of each resolved finding: its alert
// history is forgotten, so a regression (the same deterministic id reopened by
// a later observation) alerts again, and its input fingerprint is cleared, so
// that regression is re-enriched on its first visit instead of waiting out the
// freshness backstop. finding.Service calls it after every resolve. Both writes
// are attempted; the error joins whichever failed.
func (s *Service) FindingsResolved(ctx context.Context, findingIDs []string) error {
	err := errors.Join(
		s.repo.ClearAlertStates(ctx, findingIDs),
		s.repo.InvalidateFingerprints(ctx, findingIDs),
	)
	if err != nil {
		return fmt.Errorf("FindingsResolved: %w", err)
	}
	return nil
}

// PruneAlertStates drops alert state for findings not enriched since
// olderThan — findings gone without a resolve.
func (s *Service) PruneAlertStates(ctx context.Context, olderThan time.Time) (int64, error) {
	n, err := s.repo.PruneAlertStates(ctx, olderThan)
	if err != nil {
		return 0, fmt.Errorf("PruneAlertStates: %w", err)
	}
	return n, nil
}

// FullPassNeeded reports whether the deployed logic (Signature) differs from
// the one a pass last completed for — i.e. whether a field's logic changed
// without every finding it reaches having been re-scored or backfilled since.
// Fail-safe: a read error reports true, because re-running a pass is
// recoverable and skipping one leaves the corpus silently serving stale
// verdicts.
func (s *Service) FullPassNeeded(ctx context.Context) (bool, string, error) {
	last, err := s.repo.LastFullPassVersion(ctx)
	if err != nil {
		return true, last, err
	}
	return last != Signature(), last, nil
}

// StaleLogic counts the open findings whose stored verdict a re-score must
// recompute: computed under another global LogicVersion (or before it was
// recorded), or under a version of a re-scored field other than the one the
// finding's key is computed under now, however long ago: the findings a bump
// has not reached yet. A resolved or vanished finding's fingerprint is
// cleared, so it is not one. A failed read is an error, never 0.
func (s *Service) StaleLogic(ctx context.Context) (int, error) {
	n, err := s.repo.CountStaleLogic(ctx)
	if err != nil {
		return 0, fmt.Errorf("StaleLogic: %w", err)
	}
	return n, nil
}

// StaleLogicIDs lists the findings StaleLogic counts, in id order after
// afterID, at most limit. A non-empty band lists only the findings whose
// stored verdict (the one still on the old logic) is in that score band.
func (s *Service) StaleLogicIDs(ctx context.Context, band, afterID string, limit int) ([]string, error) {
	ids, err := s.repo.StaleLogicIDs(ctx, band, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("StaleLogicIDs: %w", err)
	}
	return ids, nil
}

// PendingBackfill counts, over every backfilled field, the open findings a
// backfill has still to fill. A failed read is an error, never 0.
func (s *Service) PendingBackfill(ctx context.Context) (int, error) {
	total := 0
	for _, l := range Fields {
		if l.Backfill == nil {
			continue
		}
		n, err := s.repo.CountBackfill(ctx, l.Field)
		if err != nil {
			return 0, fmt.Errorf("PendingBackfill: %w", err)
		}
		total += n
	}
	return total, nil
}

// BackfillIDs lists, in id order after afterID, at most limit of the open
// findings a backfill of f has still to fill.
func (s *Service) BackfillIDs(ctx context.Context, f Field, afterID string, limit int) ([]string, error) {
	ids, err := s.repo.BackfillIDs(ctx, f, afterID, limit)
	if err != nil {
		return nil, fmt.Errorf("BackfillIDs: %w", err)
	}
	return ids, nil
}

// MarkBackfilled records that a backfill filled f for each finding in keys
// (by id), at the version its key is computed under.
func (s *Service) MarkBackfilled(ctx context.Context, f Field, keys map[string]Key) error {
	l, ok := Logic(f)
	if !ok || l.Backfill == nil {
		return fmt.Errorf("MarkBackfilled: %s is not a backfilled field", f)
	}
	byVersion := map[int][]string{}
	for id, k := range keys {
		v := l.VersionFor(k)
		byVersion[v] = append(byVersion[v], id)
	}
	for v, ids := range byVersion {
		if err := s.repo.MarkBackfilled(ctx, f, v, ids); err != nil {
			return fmt.Errorf("MarkBackfilled: %w", err)
		}
	}
	return nil
}

// RecordKey stores the scope key of a finding whose cached row was written
// before keys were (Entry.Key unknown), when the change gate has just found
// its verdict current under inputFP. Until then a scoped bump counts the row
// stale (an unknown key is in every scope) while the gate, which hashes the
// real key, skips it as fresh, so the pass would walk it without converging.
// A no-op for a row whose key is stored, or whose fingerprint moved.
func (s *Service) RecordKey(ctx context.Context, findingID string, k Key, inputFP string) error {
	if k.Unknown() {
		return nil
	}
	if err := s.repo.RecordKey(ctx, findingID, k, inputFP); err != nil {
		return fmt.Errorf("RecordKey: %w", err)
	}
	return nil
}

// ScoreLogic reads which logic a finding's stored verdict was computed
// under. A finding with none stored is a measured ScoreLogic{} (never
// scored); a failed read is an error, never "current".
func (s *Service) ScoreLogic(ctx context.Context, findingID string) (ScoreLogic, error) {
	stored, key, err := s.repo.StoredLogic(ctx, findingID)
	if errors.Is(err, ErrNotFound) {
		return ScoreLogic{}, nil
	}
	if err != nil {
		return ScoreLogic{}, fmt.Errorf("ScoreLogic: %w", err)
	}
	return scoreLogicOf(stored, key), nil
}

// RecordRetrigger records one periodic restart of the deployed logic's pass
// and returns how many it has had, so the trigger can stop retrying a pass
// that will not converge.
func (s *Service) RecordRetrigger(ctx context.Context) (int, error) {
	n, err := s.repo.CountRetrigger(ctx, Signature())
	if err != nil {
		return 0, fmt.Errorf("RecordRetrigger: %w", err)
	}
	return n, nil
}

// MarkFullPassComplete records that a pass finished for the deployed logic.
func (s *Service) MarkFullPassComplete(ctx context.Context) error {
	return s.repo.SetLastFullPassVersion(ctx, Signature())
}
