package finding

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type storedObservationRepo struct {
	*fakeRepo
	rows    map[string]StoredObservation
	err     error
	lookups []int
	keys    [][]string
	batches map[string][]ObservedRef
}

func (r *storedObservationRepo) StoredObservationsByIDs(_ context.Context, ids, keys []string) (map[string]StoredObservation, error) {
	r.lookups = append(r.lookups, len(ids))
	r.keys = append(r.keys, keys)
	return r.rows, r.err
}
func (r *storedObservationRepo) ByIDs(context.Context, []string) ([]Finding, error) {
	return nil, errors.New("unexpected full-row observation lookup")
}
func (r *storedObservationRepo) RecordChanges(_ context.Context, batch string, refs []ObservedRef) error {
	if r.batches == nil {
		r.batches = map[string][]ObservedRef{}
	}
	r.batches[batch] = append(r.batches[batch], refs...)
	return nil
}
func (r *storedObservationRepo) ChangesPage(_ context.Context, batch, after string, limit int) ([]ObservedRef, error) {
	var page []ObservedRef
	for _, ref := range r.batches[batch] {
		if ref.ID > after && len(page) < limit {
			page = append(page, ref)
		}
	}
	return page, nil
}

func sameSeverityAndValidity(stored, observed Finding) bool {
	return stored.Severity == observed.Severity && stored.Metadata[SecretValidityKey] == observed.Metadata[SecretValidityKey]
}

func TestRecordObservedChangesReportsOnlyNewAndChangedFindings(t *testing.T) {
	old := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	now := old.Add(90 * 24 * time.Hour)
	repo := &storedObservationRepo{fakeRepo: &fakeRepo{}, rows: map[string]StoredObservation{
		"same":     {Source: "provider", Severity: SeverityHigh, FirstSeen: old},
		"severity": {Source: "provider", Severity: SeverityHigh, FirstSeen: old},
		"metadata": {Source: "provider", Severity: SeverityHigh, FirstSeen: old, Metadata: map[string]string{SecretValidityKey: SecretValidityActive}},
		"reopened": {Source: "provider", Severity: SeverityHigh, FirstSeen: old, Resolved: true},
	}}
	found := []Finding{
		{ID: "same", Source: "provider", Severity: SeverityHigh, DetectedAt: now},
		{ID: "severity", Source: "provider", Severity: SeverityCritical, DetectedAt: now},
		{ID: "metadata", Source: "provider", Severity: SeverityHigh, DetectedAt: now, Metadata: map[string]string{SecretValidityKey: SecretValidityInactive}},
		{ID: "reopened", Source: "provider", Severity: SeverityHigh, DetectedAt: now},
		{ID: "new", Source: "provider", Severity: SeverityHigh, DetectedAt: now},
	}
	keys := []string{SecretValidityKey}
	changes, err := NewService(repo).RecordObservedChanges(t.Context(), found, ObservationDiff{MetadataKeys: keys, Unchanged: sameSeverityAndValidity})
	require.NoError(t, err)
	require.Equal(t, []ObservedRef{{ID: "new", Source: "provider"}}, changes.New)
	require.Equal(t, []ObservedRef{{ID: "severity", Source: "provider"}, {ID: "metadata", Source: "provider"}, {ID: "reopened", Source: "provider"}}, changes.Changed,
		"an identical re-observation is not a change; a reopened finding is")
	require.Equal(t, [][]string{keys}, repo.keys, "only the comparison's metadata keys are read")
	require.Len(t, repo.stored, len(found), "every observation is still written")
	for _, row := range repo.stored {
		require.False(t, row.LastObservedAt.IsZero(), row.ID)
		if row.ID == "new" {
			require.True(t, row.FirstDetectedAt.IsZero(), "a new finding keeps the producer's timestamps")
			continue
		}
		require.Equal(t, old, row.FirstDetectedAt, "%s keeps its first observation", row.ID)
	}
}

func TestRecordObservedChangesFailsClosedAndReadsBoundedBatches(t *testing.T) {
	t.Run("unreadable stored versions write nothing and report nothing", func(t *testing.T) {
		failure := errors.New("history unavailable")
		repo := &storedObservationRepo{fakeRepo: &fakeRepo{}, err: failure}
		changes, err := NewService(repo).RecordObservedChanges(t.Context(), []Finding{{ID: "existing"}}, ObservationDiff{Unchanged: sameSeverityAndValidity})
		require.ErrorIs(t, err, failure)
		require.Empty(t, repo.stored)
		require.Empty(t, changes.New)
		require.Empty(t, changes.Changed)
	})
	t.Run("a missing comparison is refused, not read as unchanged", func(t *testing.T) {
		repo := &storedObservationRepo{fakeRepo: &fakeRepo{}}
		_, err := NewService(repo).RecordObservedChanges(t.Context(), []Finding{{ID: "existing"}}, ObservationDiff{})
		require.ErrorContains(t, err, "comparison required")
		require.Empty(t, repo.stored)
	})
	t.Run("stored versions are read in bounded batches", func(t *testing.T) {
		repo := &storedObservationRepo{fakeRepo: &fakeRepo{}}
		found := make([]Finding, 2*observationHistoryBatchRows+1)
		for i := range found {
			found[i] = Finding{ID: fmt.Sprintf("f-%06d", i), Source: "provider"}
		}
		changes, err := NewService(repo).RecordObservedChanges(t.Context(), found, ObservationDiff{Unchanged: sameSeverityAndValidity})
		require.NoError(t, err)
		require.Equal(t, []int{observationHistoryBatchRows, observationHistoryBatchRows, 1}, repo.lookups)
		require.Len(t, changes.New, len(found))
		require.Len(t, repo.stored, len(found))
	})
}

func TestRecordObservedChangesComparesFullRowsWithoutProjection(t *testing.T) {
	old := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	repo := &fakeRepo{stored: []Finding{
		{ID: "same", Severity: SeverityHigh, DetectedAt: old, FirstDetectedAt: old},
		{ID: "changed", Severity: SeverityHigh, DetectedAt: old, FirstDetectedAt: old},
		{ID: "reopened", Severity: SeverityHigh, DetectedAt: old, FirstDetectedAt: old, ResolvedAt: old.Add(time.Hour)},
	}}
	changes, err := NewService(repo).RecordObservedChanges(t.Context(), []Finding{
		{ID: "same", Severity: SeverityHigh}, {ID: "changed", Severity: SeverityCritical}, {ID: "reopened", Severity: SeverityHigh}, {ID: "new"},
	}, ObservationDiff{Unchanged: sameSeverityAndValidity})
	require.NoError(t, err)
	require.Equal(t, []ObservedRef{{ID: "new"}}, changes.New)
	require.Equal(t, []ObservedRef{{ID: "changed"}, {ID: "reopened"}}, changes.Changed)
}

func TestFindingChangeBatchesRequireTheirStore(t *testing.T) {
	plain := NewService(&fakeRepo{})
	require.ErrorContains(t, plain.RecordFindingChanges(t.Context(), "batch", []ObservedRef{{ID: "a"}}), "unavailable",
		"a store that cannot keep the batch must not report it kept")
	_, err := plain.ChangedFindingsPage(t.Context(), "batch", "", 10)
	require.ErrorContains(t, err, "unavailable")

	repo := &storedObservationRepo{fakeRepo: &fakeRepo{}}
	svc := NewService(repo)
	require.NoError(t, svc.RecordFindingChanges(t.Context(), "batch", []ObservedRef{{ID: "a", Source: "s"}, {ID: "b", Source: "s"}}))
	page, err := svc.ChangedFindingsPage(t.Context(), "batch", "a", 10)
	require.NoError(t, err)
	require.Equal(t, []ObservedRef{{ID: "b", Source: "s"}}, page)
}
