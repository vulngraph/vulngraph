package finding

import (
	"context"
	"fmt"
	"time"
)

// The storage implementation can project observation dates without hydrating
// payloads. Repositories without that projection retain the full-read path.
type observationHistoryReader interface {
	FirstObservationsByIDs(context.Context, []string) (map[string]time.Time, error)
}

func (s *Service) firstObservationTimes(ctx context.Context, ids []string) (map[string]time.Time, error) {
	if reader, ok := s.repo.(observationHistoryReader); ok {
		return reader.FirstObservationsByIDs(ctx, ids)
	}
	existing, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	dates := make(map[string]time.Time, len(existing))
	for _, row := range existing {
		dates[row.ID] = earliest(row.FirstDetectedAt, row.DetectedAt)
	}
	return dates, nil
}

// StoredObservation is what a re-observation needs from a finding's stored
// latest version: when it was first seen, and the producer-written inputs the
// enrichment change-gate reads (EnrichmentCheck's columns).
type StoredObservation struct {
	Source, Type, ResourceID, CheckID string
	Severity                          Severity
	FirstSeen                         time.Time
	Resolved                          bool
	Metadata                          map[string]string
}

// ObservedRef names one observed finding without its payload.
type ObservedRef struct{ ID, Source string }

// ObservedChanges is what one observation did to the stored findings. A
// finding re-observed with the same inputs is in neither list.
type ObservedChanges struct {
	// New findings had no stored version. They are unenriched, so the
	// never-enriched backfill also finds them.
	New []ObservedRef
	// Changed findings had a stored version that was resolved, or whose inputs
	// differ. They keep their previous score until re-enriched, so only a
	// drift check can find them again.
	Changed []ObservedRef
}

// ObservationDiff decides which re-observed findings changed. Unchanged
// compares the stored inputs with the observed finding; MetadataKeys are the
// metadata keys it reads, the only ones loaded from storage.
type ObservationDiff struct {
	MetadataKeys []string
	Unchanged    func(stored, observed Finding) bool
}

type storedObservationReader interface {
	StoredObservationsByIDs(context.Context, []string, []string) (map[string]StoredObservation, error)
}

func (s *Service) storedObservations(ctx context.Context, ids, metadataKeys []string) (map[string]StoredObservation, error) {
	if reader, ok := s.repo.(storedObservationReader); ok {
		return reader.StoredObservationsByIDs(ctx, ids, metadataKeys)
	}
	existing, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	stored := make(map[string]StoredObservation, len(existing))
	for _, row := range existing {
		stored[row.ID] = StoredObservation{Source: row.Source, Type: row.Type, ResourceID: row.ResourceID, CheckID: row.CheckID,
			Severity: row.Severity, FirstSeen: earliest(row.FirstDetectedAt, row.DetectedAt), Resolved: row.Resolved(), Metadata: row.Metadata}
	}
	return stored, nil
}

// RecordObservedChanges is RecordObserved that also reports which findings
// the observation created or changed, from the stored versions it already
// reads to pin FirstDetectedAt. Stored versions are read in bounded batches
// and released; only identifiers are retained.
//
// A read failure writes nothing, as in RecordObserved. A comparison is never
// skipped: a finding whose stored inputs could not be compared is not
// reported unchanged, because the read failed the whole call.
func (s *Service) RecordObservedChanges(ctx context.Context, findings []Finding, diff ObservationDiff) (ObservedChanges, error) {
	if diff.Unchanged == nil {
		return ObservedChanges{}, fmt.Errorf("RecordObservedChanges: comparison required")
	}
	var changes ObservedChanges
	for start := 0; start < len(findings); start += observationHistoryBatchRows {
		chunk := findings[start:min(start+observationHistoryBatchRows, len(findings))]
		ids := make([]string, len(chunk))
		for i, f := range chunk {
			ids[i] = f.ID
		}
		stored, err := s.storedObservations(ctx, ids, diff.MetadataKeys)
		if err != nil {
			return ObservedChanges{}, fmt.Errorf("RecordObservedChanges: %w", err)
		}
		for i, f := range chunk {
			ref := ObservedRef{ID: f.ID, Source: f.Source}
			prev, ok := stored[f.ID]
			if !ok {
				changes.New = append(changes.New, ref)
				continue
			}
			chunk[i].FirstDetectedAt = earliest(prev.FirstSeen, f.FirstDetectedAt, f.DetectedAt)
			before := Finding{ID: f.ID, Source: prev.Source, Type: prev.Type, Severity: prev.Severity,
				ResourceID: prev.ResourceID, CheckID: prev.CheckID, Metadata: prev.Metadata}
			if prev.Resolved || !diff.Unchanged(before, f) {
				changes.Changed = append(changes.Changed, ref)
			}
		}
	}
	if err := s.writeObserved(ctx, findings); err != nil {
		return ObservedChanges{}, fmt.Errorf("RecordObservedChanges: %w", err)
	}
	return changes, nil
}

type findingChangeRepo interface {
	RecordChanges(context.Context, string, []ObservedRef) error
	ChangesPage(context.Context, string, string, int) ([]ObservedRef, error)
}

// RecordFindingChanges stores a batch of changed findings for enrichment to
// page. The batch name is the caller's and must be unique per observation.
func (s *Service) RecordFindingChanges(ctx context.Context, batch string, refs []ObservedRef) error {
	r, ok := s.repo.(findingChangeRepo)
	if !ok {
		return fmt.Errorf("RecordFindingChanges: change batches unavailable")
	}
	return r.RecordChanges(ctx, batch, refs)
}

// ChangedFindingsPage returns up to limit findings of a batch after a cursor,
// in id order. A short page is the end of the batch.
func (s *Service) ChangedFindingsPage(ctx context.Context, batch, after string, limit int) ([]ObservedRef, error) {
	r, ok := s.repo.(findingChangeRepo)
	if !ok {
		return nil, fmt.Errorf("ChangedFindingsPage: change batches unavailable")
	}
	return r.ChangesPage(ctx, batch, after, limit)
}
