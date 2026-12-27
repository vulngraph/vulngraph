package jobs

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func guardDutyFinding(description, updated string) finding.Finding {
	return finding.Finding{ID: "gd1", Source: "aws_guardduty", Type: "threat",
		CheckID:    "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
		ResourceID: "arn:aws:iam::111122223333:role/app", Severity: finding.SeverityHigh,
		Score: enrich.ThresholdHigh, ScoreBand: string(enrich.BandHigh), Description: description,
		Metadata: map[string]string{finding.GuardDutyUpdatedAtKey: updated}}
}

// A GuardDuty finding GuardDuty rewrote (a new source IP, a new update time)
// is enriched and goes on to a decision on the next sweep, inside the
// freshness backstop; an unchanged one is skipped, with no decision.
func TestEnrichWorker_UpdatedGuardDutyFindingIsReenrichedAndDecided(t *testing.T) {
	const ip1, ip2 = "Credentials used from external IP address 198.51.100.10.", "Credentials used from external IP address 198.51.100.20."
	stored := guardDutyFinding(ip1, "2026-12-26T10:00:00Z")
	cachedEntry := func() enrichcache.Entry {
		in := fingerprintInput(stored)
		return enrichcache.Entry{FindingID: stored.ID, InputFP: enrichcache.Fingerprint(in), ContextFP: enrichcache.ContextFingerprint(in),
			ScoreBand: string(enrich.BandHigh), EnrichedAt: gateNow.Add(-10 * time.Minute)}
	}
	run := func(f finding.Finding) (enriched, decided int) {
		cache := newFakeEnrichCache()
		cache.entries[f.ID] = cachedEntry()
		e := &fakeEnricher{score: enrich.Score{Value: enrich.ThresholdHigh, Band: enrich.BandHigh}}
		sup := &fakeSuppressionChecker{}
		w := gatedWorker(e, cache, f)
		w.suppress = sup
		require.NoError(t, w.Work(context.Background(), &river.Job[EnrichArgs]{Args: EnrichArgs{FindingID: f.ID}}))
		// The suppression check is the decide path's first step: it runs
		// only for a finding that goes on to a decision.
		return e.calls, sup.calls
	}

	enriched, decided := run(stored)
	require.Zero(t, enriched, "unchanged: skipped")
	require.Zero(t, decided, "unchanged: no new decision")

	for name, f := range map[string]finding.Finding{
		"GuardDuty updated with a new source IP": guardDutyFinding(ip2, "2026-12-27T15:11:35Z"),
		"GuardDuty updated":                      guardDutyFinding(ip1, "2026-12-27T15:11:35Z"),
	} {
		enriched, decided := run(f)
		require.Equal(t, 1, enriched, name)
		require.Equal(t, 1, decided, name)
	}
}

// The sync's observation diff offers a GuardDuty finding for enrichment when
// GuardDuty updated it. The update time stands for the description, which
// the diff and the drift sweep's check never read: a row read without its
// description fingerprints as the whole finding does. Only a threat
// finding's fingerprint carries the threat evidence.
func TestObservationDiff_GuardDutyUpdateIsAChange(t *testing.T) {
	stored := guardDutyFinding("", "2026-12-26T10:00:00Z")
	none := observationDiff(map[string]bool{})
	require.Contains(t, none.MetadataKeys, finding.GuardDutyUpdatedAtKey)

	reobserved := guardDutyFinding("Credentials used from external IP address 198.51.100.10.", "2026-12-26T10:00:00Z")
	require.True(t, none.Unchanged(stored, reobserved), "the same update is no change")
	require.Equal(t, fingerprintInput(reobserved), fingerprintInput(stored), "a narrow read fingerprints as the full row")

	updated := guardDutyFinding("Credentials used from external IP address 198.51.100.20.", "2026-12-27T15:11:35Z")
	require.False(t, none.Unchanged(stored, updated))

	other := finding.Finding{ID: "c1", Source: "cspm", Type: "misconfiguration", Description: "x",
		Metadata: maps.Clone(stored.Metadata)}
	require.Empty(t, fingerprintInput(other).ThreatEvidence)
}

// The drift sweep's check reads the GuardDuty update time and never the
// description: an unchanged GuardDuty finding enriched with its description
// is not admitted again, and one GuardDuty updated since is.
func TestSweepCheck_AdmitsOnlyAnUpdatedGuardDutyFinding(t *testing.T) {
	enriched := guardDutyFinding("Credentials used from external IP address 198.51.100.10.", "2026-12-26T10:00:00Z")
	unchanged, updated := enriched, guardDutyFinding("", "2026-12-27T15:11:35Z")
	unchanged.ID, updated.ID = "gd-same", "gd-updated"
	unchanged.Description = ""
	cache := newFakeEnrichCache()
	for _, id := range []string{unchanged.ID, updated.ID} {
		f := enriched
		f.ID = id
		cache.entries[id] = cachedFP(f, time.Minute)
	}
	reader := &sweepCheckReader{rows: map[string]finding.Finding{unchanged.ID: unchanged, updated.ID: updated}}
	checker := &enrichmentSweepChecker{worker: &EnrichWorker{cache: cache, now: func() time.Time { return gateNow }}, findings: reader}

	got, err := checkTestIDs(checker, t.Context(), "aws_guardduty", []string{unchanged.ID, updated.ID})
	require.NoError(t, err)
	require.Equal(t, []string{updated.ID}, got)
	require.Contains(t, reader.keys, finding.GuardDutyUpdatedAtKey)
}
