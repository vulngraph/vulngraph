//go:build integration

package enrich

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
)

// Exercise the same source registration used by the worker through finding
// and factor persistence, including later moves, resolutions and reopens.
func TestPeerScoringPublishesOpenEvidenceAcrossGraphModes(t *testing.T) {
	ctx, findings, base, prefix := enrichHarness(t)
	signals := base.signals.(*SignalCHRepo)
	t.Cleanup(func() {
		for _, table := range []string{"findings", "finding_enrichment", "signals"} {
			_ = signals.ch.Exec(context.Background(), "ALTER TABLE "+table+" DELETE WHERE startsWith(id, ?)", prefix)
		}
	})
	row := func(id, typ, check string) finding.Finding {
		return finding.Finding{ID: prefix + id, ResourceID: prefix, Source: "aws_guardduty", Type: typ, CheckID: check, Severity: finding.SeverityLow, DetectedAt: time.Now()}
	}
	dns := row("dns", "threat", "Trojan:EC2/PhishingDomainRequest!DNS")
	threat := row("threat", "threat", "Backdoor:EC2/C&CActivity.B")
	self := row("self", "ciem_privesc", "tech-a")
	duplicate := row("dup", "ciem_privesc", "tech-a")
	other := row("other", "ciem_privesc", "tech-b")
	exposed := row("exposure", "exposure", "aws-s3-public-bucket")
	exposed.Severity = finding.SeverityHigh
	exposed.Source = "cspm"
	rows := []finding.Finding{dns, threat, self, duplicate, other, exposed}
	for i := range 215 {
		f := row(fmt.Sprint("noise", i), "hygiene", "unrelated")
		f.Source = "cspm"
		rows = append(rows, f)
	}
	require.NoError(t, findings.RecordObserved(ctx, rows))
	check := func(t *testing.T, reach ReachProvider, corroborated bool, points int, wantExposure bool) {
		t.Helper()
		s := NewService(findings, signals, []Source{BaseSeverity{}}, WithPeerScoring(signals, reach))
		read := s.readPeers
		reads := 0
		s.readPeers = func(ctx context.Context, ids []string) (map[string]*peerWitnesses, error) {
			reads++
			require.Equal(t, []string{prefix}, ids)
			return read(ctx, ids)
		}
		rows := []finding.Finding{dns, self}
		scorer, inputs := s.PreparePeerScoring(ctx, rows)
		require.Len(t, inputs, 2)
		scores, err := scorer.EnrichBatch(ctx, rows)
		require.NoError(t, err)
		require.Equal(t, 1, reads)
		for i, target := range []finding.Finding{dns, self} {
			persisted, err := findings.Get(ctx, target.ID)
			require.NoError(t, err)
			require.Equal(t, scores[i].Value, persisted.Score)
			factors, err := signals.Factors(ctx, target.ID)
			require.NoError(t, err)
			require.Equal(t, scores[i].Factors, factors)
			bySource := map[string]Factor{}
			for _, factor := range factors {
				bySource[factor.Source] = factor
			}
			_, hasExposure := bySource[sourceToxicCombo]
			require.Equal(t, wantExposure, hasExposure)
			if i == 0 {
				if corroborated {
					require.Equal(t, ThresholdHigh, bySource[sourceThreatFloor].Floor)
					require.GreaterOrEqual(t, int(persisted.Score), ThresholdHigh)
				} else {
					require.Equal(t, ThresholdHigh, bySource[sourceThreatFloor].Ceiling)
					require.Less(t, int(persisted.Score), ThresholdHigh)
				}
			} else {
				require.Equal(t, points, bySource[sourceAttackPaths].Points)
			}
		}
	}
	for _, mode := range []struct {
		name  string
		reach ReachProvider
	}{
		{"ready", fakeReach{hops: 3, ok: true}}, {"busy", fakeReach{err: fmt.Errorf("busy")}}, {"disabled", nil},
	} {
		t.Run(mode.name, func(t *testing.T) { check(t, mode.reach, true, 14, true) })
	}
	// Keep the corroborator open on a different resource. Its previous version
	// on this host must not corroborate. A resolved duplicate no longer counts.
	threat.ResourceID = prefix + "-other"
	threat.Source = "gcp_scc" // another physical (source,id) key retains the prior host row
	require.NoError(t, findings.RecordObserved(ctx, []finding.Finding{threat}))
	require.NoError(t, findings.Resolve(ctx, []finding.Finding{duplicate, other}, finding.ReasonFixed))
	exposed.Severity = finding.SeverityLow // same check now records only a missing guardrail
	require.NoError(t, findings.RecordObserved(ctx, []finding.Finding{exposed}))
	check(t, nil, false, 0, false)
	threat.ResourceID = prefix
	threat.Source = "aws_guardduty"
	require.NoError(t, findings.RecordObserved(ctx, []finding.Finding{threat, other}))
	check(t, nil, true, 8, false)
}

func TestStoredGKEPeerNeedsObservedAllowlist(t *testing.T) {
	url := os.Getenv("TEST_CLICKHOUSE_URL")
	if url == "" {
		url = chDSN
	}
	ctx := t.Context()
	ch, err := db.NewCH(ctx, url, 2)
	require.NoError(t, err)
	defer ch.Close()
	prefix := "gke-peer-" + uuid.NewString()
	defer func() {
		require.NoError(t, ch.Exec(context.Background(), "ALTER TABLE findings DELETE WHERE id=? SETTINGS mutations_sync=1", prefix))
	}()
	repo := finding.NewCHRepo(ch)
	signals := NewSignalCHRepo(ch)
	f := finding.Finding{ID: prefix, ResourceID: prefix, CheckID: "gcp-gke-public-endpoint", Type: "exposure", Source: "cspm", Severity: finding.SeverityHigh, DetectedAt: time.Now()}
	for _, verified := range []bool{false, true, false} {
		f.Metadata = nil
		if verified {
			f.Metadata = map[string]string{finding.GKEOpenEndpointKey: "true"}
		}
		require.NoError(t, repo.Upsert(ctx, []finding.Finding{f}))
		peers, err := signals.openPeers(ctx, []string{prefix})
		require.NoError(t, err)
		require.Contains(t, peers, prefix)
		require.Equal(t, verified, peers[prefix].exposure)
	}
}
