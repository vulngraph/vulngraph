package enrich

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type batchSignalFake struct {
	fakeSignalRepo
	batches  [][]FactorWrite
	batchErr error
	single   []FactorWrite
}

func (r *batchSignalFake) WriteFactors(_ context.Context, id, resource string, score Score) error {
	r.single = append(r.single, FactorWrite{FindingID: id, ResourceID: resource, Score: score})
	return r.err
}
func (r *batchSignalFake) WriteFactorBatch(_ context.Context, rows []FactorWrite) error {
	r.batches = append(r.batches, slices.Clone(rows))
	return r.batchErr
}
func batchFindings(n int) []finding.Finding {
	out := make([]finding.Finding, n)
	severities := []finding.Severity{finding.SeverityInfo, finding.SeverityLow, finding.SeverityMedium, finding.SeverityHigh, finding.SeverityCritical}
	for i := range out {
		out[i] = finding.Finding{ID: fmt.Sprintf("finding-%d", i), Source: "cspm", Type: "exposure", Severity: severities[i%len(severities)], ResourceID: fmt.Sprintf("resource-%d", i/20), ResourceType: "s3_bucket"}
	}
	return out
}
func normalizeScore(s Score) Score {
	s.Factors = slices.Clone(s.Factors)
	slices.SortFunc(s.Factors, func(a, b Factor) int {
		if a.Source < b.Source {
			return -1
		}
		if a.Source > b.Source {
			return 1
		}
		return 0
	})
	return s
}
func TestEnrichBatchMatchesSingleScorerAndBatchesWrites(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	sources := []Source{BaseSeverity{}, KEV{}, ExposureType{}, fakeSource{name: "unavailable", err: errors.New("unmeasured")}}
	fw, sr := &fakeFindingWriter{}, &batchSignalFake{}
	reference := NewService(fw, sr, sources)
	reference.now = func() time.Time { return now }
	rows := batchFindings(MaxBatchFindings)
	expected := make([]Score, len(rows))
	for i, f := range rows {
		score, err := reference.Enrich(context.Background(), f)
		require.NoError(t, err)
		expected[i] = normalizeScore(score)
	}
	bw, bs := &fakeFindingWriter{}, &batchSignalFake{}
	candidate := NewService(bw, bs, sources)
	candidate.now = func() time.Time { return now }
	actual, err := candidate.EnrichBatch(context.Background(), rows)
	require.NoError(t, err)
	for i := range actual {
		actual[i] = normalizeScore(actual[i])
	}
	require.Equal(t, expected, actual)
	require.Equal(t, fw.recorded, bw.recorded)
	require.Len(t, sr.single, len(rows))
	require.Empty(t, bs.single)
	require.Len(t, bs.batches, 1)
	for i, f := range bs.batches[0] {
		require.Equal(t, rows[i].ID, f.FindingID)
		require.Equal(t, expected[i], normalizeScore(f.Score))
	}
}

type batchSourceHook struct{ fn func(finding.Finding) }

func (batchSourceHook) Name() string { return "hook" }
func (h batchSourceHook) Evaluate(_ context.Context, f finding.Finding) (Factor, bool, error) {
	h.fn(f)
	return Factor{}, false, nil
}

func TestEnrichBatchRechecksKEVAfterBuffering(t *testing.T) {
	rows := batchFindings(2)
	rows[0].CheckID = "CVE-2026-10001"
	fw, sr := &fakeFindingWriter{stored: map[string]finding.Finding{}}, &batchSignalFake{}
	hook := batchSourceHook{fn: func(f finding.Finding) {
		if f.ID == rows[1].ID {
			fresh := rows[0]
			fresh.KnownExploited = true
			fw.stored[fresh.ID] = fresh
		}
	}}
	svc := NewService(fw, sr, []Source{BaseSeverity{}, KEV{}, hook})
	scores, err := svc.EnrichBatch(context.Background(), rows)
	require.NoError(t, err)
	require.Equal(t, BandPage, scores[0].Band)
	require.True(t, fw.recorded[0].KnownExploited)
	require.Equal(t, 1, fw.reads, "one KEV read a page, at publication; none per finding")
}

// However many CVE findings a page holds, their stored KEV flags are read in
// one call; the single-finding path reads its one finding's flag once.
func TestEnrichKEVReadsAreBounded(t *testing.T) {
	for _, n := range []int{1, 5, MaxBatchFindings} {
		rows := batchFindings(n)
		for i := range rows {
			rows[i].CheckID = fmt.Sprintf("CVE-2026-%05d", i)
		}
		fw := &fakeFindingWriter{}
		svc := NewService(fw, &batchSignalFake{}, []Source{BaseSeverity{}, KEV{}})
		_, err := svc.EnrichBatch(context.Background(), rows)
		require.NoError(t, err)
		require.Equal(t, 1, fw.reads, "page of %d: one KEV read", n)
	}
	fw := &fakeFindingWriter{}
	svc := NewService(fw, &batchSignalFake{}, []Source{BaseSeverity{}, KEV{}})
	f := batchFindings(1)[0]
	f.CheckID = "CVE-2026-00001"
	_, err := svc.Enrich(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, 1, fw.reads, "a single enrich reads its flag once")
}

func TestEnrichBatchInterruptedEvaluationPublishesNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rows := batchFindings(2)
	fw, sr := &fakeFindingWriter{}, &batchSignalFake{}
	svc := NewService(fw, sr, []Source{BaseSeverity{}, batchSourceHook{fn: func(f finding.Finding) {
		if f.ID == rows[1].ID {
			cancel()
		}
	}}})
	result, err := svc.EnrichBatch(ctx, rows)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, result)
	require.Empty(t, fw.recorded)
	require.Empty(t, sr.batches)
}

func TestEnrichBatchFailureDoesNotReportPartialSuccess(t *testing.T) {
	failure := errors.New("factor storage unavailable")
	fw, sr := &fakeFindingWriter{}, &batchSignalFake{batchErr: failure}
	svc := NewService(fw, sr, []Source{BaseSeverity{}})
	result, err := svc.EnrichBatch(context.Background(), batchFindings(2))
	require.ErrorIs(t, err, failure)
	require.Nil(t, result)
	require.Len(t, fw.recorded, 2, "other table can have committed; caller must not checkpoint")
}

func TestEnrichBatchValidatesBeforeEvaluating(t *testing.T) {
	for _, tc := range []struct {
		name string
		rows []finding.Finding
	}{
		{"oversize", batchFindings(MaxBatchFindings + 1)},
		{"duplicate", []finding.Finding{{ID: "same"}, {ID: "same"}}},
		{"empty-id", []finding.Finding{{}}},
		{"resolved", []finding.Finding{{ID: "resolved", ResolvedAt: time.Now()}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw, sr := &fakeFindingWriter{}, &batchSignalFake{}
			svc := NewService(fw, sr, []Source{batchSourceHook{fn: func(f finding.Finding) { t.Errorf("evaluated invalid batch: %s", f.ID) }}})
			result, err := svc.EnrichBatch(context.Background(), tc.rows)
			require.Error(t, err)
			require.Nil(t, result)
			require.Empty(t, fw.recorded)
			require.Empty(t, sr.batches)
		})
	}
}

// One enrich batch is one belief write. Writing them one by one, after the
// batch's other writes, is what timed them out waiting for a ClickHouse slot.
func TestEnrichBatchFormsAllBeliefsInOneWrite(t *testing.T) {
	rows := batchFindings(MaxBatchFindings)
	rows[3].ResourceID = "" // no resource, no belief
	bf := &fakeBeliefFormer{}
	svc := NewService(&fakeFindingWriter{}, &batchSignalFake{}, []Source{BaseSeverity{}}, WithBeliefFormer(bf))

	_, err := svc.EnrichBatch(context.Background(), rows)
	require.NoError(t, err)
	require.Len(t, bf.calls, 1, "one belief write per enrich batch")
	got := bf.calls[0]
	require.Len(t, got, len(rows)-1)
	want := slices.Delete(slices.Clone(rows), 3, 4)
	for i, in := range got {
		require.Equal(t, want[i].ID, in.FindingID)
		require.Equal(t, want[i].ResourceID, in.ResourceID)
	}
}

// A failed belief write fails the whole batch, so the caller retries and never
// checkpoints a batch whose beliefs were not written.
func TestEnrichBatchBeliefFailureFailsTheBatch(t *testing.T) {
	failure := errors.New("Upsert: Batch: context deadline exceeded")
	fw, sr := &fakeFindingWriter{}, &batchSignalFake{}
	bf := &fakeBeliefFormer{err: failure}
	svc := NewService(fw, sr, []Source{BaseSeverity{}}, WithBeliefFormer(bf))

	result, err := svc.EnrichBatch(context.Background(), batchFindings(3))
	require.ErrorIs(t, err, failure)
	require.ErrorContains(t, err, "form beliefs")
	require.Nil(t, result, "no score is reported for a batch whose beliefs were lost")
}
