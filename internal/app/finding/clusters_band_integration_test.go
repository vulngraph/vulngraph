//go:build integration

package finding

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Home's "lower-risk findings (monitor)" tile is the summary's by_band
// monitor count, and its link opens the cluster view with band=monitor: the
// clusters' instances add up to the tile's count in both query forms, and no
// higher-band instance is among them.
func TestCHRepo_ClustersBandMatchesSummaryByBand(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	sfx := time.Now().Format("150405.000000")
	src := "band-src-" + sfx
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE source = ?", src)
		_ = ch.Exec(ctx, "ALTER TABLE finding_enrichment DELETE WHERE endsWith(id, ?)", sfx)
	})
	now := time.Now().Truncate(time.Second)
	seed := []struct {
		check, band string
		score       uint8
	}{
		{"a", "monitor", 10}, {"a", "monitor", 20}, {"a", "high", 80},
		{"b", "monitor", 5}, {"c", "page", 95},
	}
	for i, s := range seed {
		f := Finding{ID: fmt.Sprintf("band-%d-%s", i, sfx), Source: src, Type: "posture", Severity: SeverityLow,
			Title: "Band finding " + s.check, ResourceID: fmt.Sprintf("res-%d-%s", i, sfx), CheckID: "band-check-" + s.check + "-" + sfx, DetectedAt: now}
		require.NoError(t, repo.Upsert(ctx, []Finding{f}))
		require.NoError(t, repo.UpsertEnrichment(ctx, []Enrichment{{ID: f.ID, Score: s.score, ScoreBand: s.band, EnrichedAt: now}}))
	}

	sum, err := repo.Summary(ctx, Filter{Source: src})
	require.NoError(t, err)
	require.Equal(t, 3, sum.ByBand["monitor"])

	for name, f := range map[string]Filter{
		"unfiltered (full-table read)": {},
		"filtered (argMax read)":       {Source: src},
	} {
		t.Run(name, func(t *testing.T) {
			clusters, _, err := repo.Clusters(ctx, f, ClusterPage{Band: "monitor"})
			require.NoError(t, err)
			instances := 0
			for _, c := range clusters {
				if c.Source != src {
					continue
				}
				require.Equal(t, "monitor", c.WorstBand, "no higher-band instance is in a monitor cluster")
				instances += c.Instances
			}
			require.Equal(t, sum.ByBand["monitor"], instances, "the tile's link lists the tile's count")
		})
	}
}
