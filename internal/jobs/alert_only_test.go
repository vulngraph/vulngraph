package jobs

import (
	"context"
	"testing"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// ADR 103: an alert-only runtime sensor finding never reaches scoring,
// adjudication or a decision, whichever job is handed one.

func alertOnlyFinding() finding.Finding {
	return finding.Finding{ID: finding.AlertOnlyIDPrefix + "f1", Source: finding.AlertOnlySource, Type: finding.AlertOnlyType,
		Severity: finding.SeverityCritical, ResourceID: "prod/deployment/shop/web", Score: 95, ScoreBand: "page"}
}

func TestEnrichWorker_SkipsAlertOnly(t *testing.T) {
	e := &fakeEnricher{}
	w := &EnrichWorker{enrich: e, findings: newFakeFetcher(alertOnlyFinding())}
	require.NoError(t, w.Work(context.Background(), &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: alertOnlyFinding().ID}}))
	require.Zero(t, e.calls, "never scored")

	// Its cached fingerprint is cleared: an old-version entry for a finding
	// that is never scored would hold a re-score pass open forever.
	cache := newFakeEnrichCache()
	w = &EnrichWorker{enrich: e, findings: newFakeFetcher(alertOnlyFinding()), cache: cache}
	require.NoError(t, w.Work(context.Background(), &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: alertOnlyFinding().ID}}))
	require.Equal(t, []string{alertOnlyFinding().ID}, cache.invalidated)
}

func TestRespondWorker_CancelsAlertOnly(t *testing.T) {
	d := &fakeDecider{}
	w := respondWorker(d, alertOnlyFinding())
	err := w.Work(context.Background(), &river.Job[DecideArgs]{Args: DecideArgs{Finding: alertOnlyFinding()}})
	require.ErrorIs(t, err, respond.ErrAlertOnly, "cancelled before the re-read, on the snapshot")
	require.Empty(t, d.got.ID, "never decided on")
}

func TestAdjudicateWorker_SkipsAlertOnly(t *testing.T) {
	src, store := eligibleFindings(alertOnlyFinding())
	w := &AdjudicateWorker{
		findings:    src,
		assembler:   &fakeAssembler{},
		adjudicator: belief.NewAdjudicator(store, &recordingSampler{}, belief.DefaultSweepConfig()),
	}
	require.NoError(t, w.Work(context.Background(), &river.Job[AdjudicateArgs]{}))
	require.Empty(t, store.saved, "never forms a belief")
}
