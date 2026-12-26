//go:build integration

package finding

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Instances that tie on the top score resolve to the smallest id in both query
// forms, whatever order their rows were written in; a lower-scored instance
// never wins on its id alone. The cluster's severity and fix come from that
// same instance; its title is the one every instance shares (clusterTitle),
// here the prefix of "Tied finding 0" … "Tied finding c".
func TestCHRepo_ClustersTopFindingTieBreak(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	sfx := time.Now().Format("150405.000000")
	src := "tie-src-" + sfx
	check := "tie-check-" + sfx
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE source = ?", src)
		_ = ch.Exec(ctx, "ALTER TABLE finding_enrichment DELETE WHERE endsWith(id, ?)", sfx)
	})

	now := time.Now().Truncate(time.Second)
	severity := map[string]Severity{"0": SeverityLow, "a": SeverityCritical, "b": SeverityMedium, "c": SeverityHigh}
	mk := func(name string) Finding {
		return Finding{ID: "tie-" + name + "-" + sfx, Source: src, Type: "posture", Severity: severity[name],
			Title: "Tied finding " + name, ResourceID: "res-" + name + "-" + sfx, CheckID: check, Remediation: "fix " + name, DetectedAt: now}
	}
	// Written one row per insert, largest tied id first, so the smallest tied id
	// is neither the first nor the last row the aggregation can meet.
	for _, name := range []string{"0", "c", "a", "b"} {
		f := mk(name)
		require.NoError(t, repo.Upsert(ctx, []Finding{f}))
		score := uint8(100)
		if name == "0" {
			score = 10 // the smallest id, but not the top score
		}
		require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: f.ID, Score: score, ScoreBand: "page", EnrichedAt: now}}))
	}
	want := mk("a")

	for name, f := range map[string]Filter{
		"unfiltered (full-table read)": {},
		"filtered (argMax read)":       {Source: src},
	} {
		t.Run(name, func(t *testing.T) {
			for range 3 {
				clusters, _, err := repo.Clusters(ctx, f, ClusterPage{})
				require.NoError(t, err)
				var got *Cluster
				for i := range clusters {
					if clusters[i].Source == src && clusters[i].CheckID == check {
						got = &clusters[i]
					}
				}
				require.NotNil(t, got, "the seeded cluster is on the first page")
				require.Equal(t, uint8(100), got.MaxScore)
				require.Equal(t, 4, got.Instances)
				require.Equal(t, 4, got.Remediations)
				require.Equal(t, want.ID, got.TopFindingID)
				require.Equal(t, "Tied finding", got.Title, "the shared prefix, not the top instance's own title")
				require.Equal(t, want.Severity, got.Severity)
				require.Equal(t, want.Remediation, got.Remediation)
			}
		})
	}
}
