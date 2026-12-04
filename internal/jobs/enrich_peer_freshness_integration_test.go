//go:build integration

package jobs

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

// Two already-scored DNS findings keep unchanged producer rows and graph
// inputs throughout. Only a separate finding moves, resolves and reopens.
func TestWorkerPeerMovesInvalidateBothResources(t *testing.T) {
	url := os.Getenv("TEST_CLICKHOUSE_URL")
	if url == "" {
		url = chDSN
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, url, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	prefix := "peer-cache-" + uuid.NewString()
	t.Cleanup(func() {
		for _, table := range []string{"findings", "finding_enrichment", "signals", "finding_changes"} {
			require.NoError(t, ch.Exec(context.Background(), "ALTER TABLE "+table+" DELETE WHERE startsWith(id, ?)", prefix))
		}
	})
	stamp := time.Now()
	clock := func() time.Time { stamp = stamp.Add(time.Second); return stamp }
	findings := finding.NewService(finding.NewCHRepo(ch, finding.WithClock(clock)))
	signals := enrich.NewSignalCHRepo(ch)
	scorer := enrich.NewService(findings, signals, []enrich.Source{enrich.BaseSeverity{}}, enrich.WithPeerScoring(signals, nil))
	cache := &batchWorkCache{fakeEnrichCache: newFakeEnrichCache()}
	worker := &EnrichWorker{findings: findings, enrich: scorer, cache: cache}
	processor := &batchEnrichmentProcessor{worker: worker, findings: findings}
	checker := &enrichmentSweepChecker{worker: worker, findings: findings}
	makeRow := func(label, resource, check string) finding.Finding {
		return finding.Finding{ID: prefix + label, Source: "aws_guardduty", Type: "threat", CheckID: check,
			ResourceID: prefix + resource, Severity: finding.SeverityLow, DetectedAt: time.Now()}
	}
	left := makeRow("1", "left", "Trojan:EC2/PhishingDomainRequest!DNS")
	right := makeRow("2", "right", left.CheckID)
	peer := makeRow("3", "left", "Backdoor:EC2/C&CActivity.B")
	require.NoError(t, findings.RecordObserved(ctx, []finding.Finding{left, right}))
	singleton := func(id string) {
		require.NoError(t, worker.Work(ctx, &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: id}}))
	}
	batch := func() {
		require.NoError(t, processor.ProcessEnrichment(ctx, []enrichwork.Input{{ID: left.ID, Source: left.Source}, {ID: right.ID, Source: right.Source}}))
	}
	check := func(want ...string) {
		t.Helper()
		_, needed, err := checker.Page(ctx, finding.SweepRange{Source: left.Source, ThroughID: right.ID}, prefix, 10, stamp.Add(time.Hour))
		require.NoError(t, err)
		require.ElementsMatch(t, want, needed)
	}
	floor := func(subject string, present bool) {
		t.Helper()
		f, err := findings.Get(ctx, subject)
		require.NoError(t, err)
		factors, err := signals.Factors(ctx, subject)
		require.NoError(t, err)
		for _, ff := range factors {
			if ff.Source == "threat_floor" {
				require.Equal(t, present, int(ff.Floor) == enrich.ThresholdHigh)
				require.Equal(t, present, int(f.Score) >= enrich.ThresholdHigh)
				return
			}
		}
		t.Fatal("missing threat_floor factor")
	}
	cold := observationDiff(map[string]bool{})
	observe := func(wantResources ...string) {
		t.Helper()
		var recorded recordedFindings
		require.NoError(t, recorded.record(ctx, findings, nil, []finding.Finding{peer}, cold, ""))
		changes := recorded.changes
		expected := map[string]bool{}
		for _, r := range wantResources {
			expected[r] = true
		}
		if len(expected) == 0 {
			require.Empty(t, changes.PeerResources)
			return
		}
		require.Equal(t, expected, changes.PeerResources)
		queue := newMemoryChangeQueue(100)
		offerObservedChanges(ctx, queue, findings, changes, uuid.NewString())
		require.NotEmpty(t, queue.started)
		// Read the actual server-side sibling batch through the consumer's paged API.
		var refs []string
		after := ""
		for {
			page, err := findings.ChangedFindingsPage(ctx, queue.started[len(queue.started)-1], after, 1)
			require.NoError(t, err)
			if len(page) == 0 {
				break
			}
			refs = append(refs, page[0].ID)
			after = page[0].ID
		}
		for _, f := range []finding.Finding{left, right} {
			require.Equal(t, expected[f.ResourceID], slices.Contains(refs, f.ID), fmt.Sprint(refs))
		}
	}
	singleton(left.ID)
	batch()
	check()
	floor(left.ID, false)
	observe(left.ResourceID)
	check(left.ID)
	singleton(left.ID)
	floor(left.ID, true)
	observe() // repeated observation emits no sibling batch
	peer.ResourceID = right.ResourceID
	peer.Source = "gcp_scc" // retain a physical old-source row on left
	observe(left.ResourceID, right.ResourceID)
	oldOnly := uuid.NewString()
	require.NoError(t, findings.RecordPeerChanges(ctx, oldOnly, []string{left.ResourceID}))
	oldRefs, err := findings.ChangedFindingsPage(ctx, oldOnly, "", 10)
	require.NoError(t, err)
	require.Equal(t, []finding.ObservedRef{{ID: left.ID, Source: left.Source}}, oldRefs, "old physical peer version must not be offered")
	check(left.ID, right.ID)
	batch()
	floor(left.ID, false)
	floor(right.ID, true)
	check()
	var resolvedBatch string
	findings.WithResolvedRows(func(ctx context.Context, rows []finding.Finding) {
		changes := resolvedPeerChanges(rows)
		require.Equal(t, map[string]bool{right.ResourceID: true}, changes.PeerResources)
		q := newMemoryChangeQueue(100)
		offerObservedChanges(ctx, q, findings, changes, uuid.NewString())
		require.Len(t, q.started, 1)
		resolvedBatch = q.started[0]
	})
	require.NoError(t, findings.Resolve(ctx, []finding.Finding{{ID: peer.ID}}, finding.ReasonFixed))
	refs, err := findings.ChangedFindingsPage(ctx, resolvedBatch, "", 10)
	require.NoError(t, err)
	require.Equal(t, []finding.ObservedRef{{ID: right.ID, Source: right.Source}}, refs, "closed peer and old location excluded")
	check(right.ID)
	singleton(right.ID)
	floor(right.ID, false)
	observe(right.ResourceID)
	check(right.ID)
	batch()
	floor(right.ID, true)
	check()
}
