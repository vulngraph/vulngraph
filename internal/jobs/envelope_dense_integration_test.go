//go:build integration

package jobs

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The repeating global distribution has mean 20, including quiet assets and
// high-density assets. Scope boundaries do not change the total finding count.
var envelopeDenseCounts = [...]int{300, 60, 10, 10, 10, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}

type envelopeDenseKey struct{}

type envelopeDensePlan struct {
	Offsets []int `json:"scope_asset_offsets"`
	Total   int   `json:"active_findings_initial"`
}

func envelopeDense(ctx context.Context) *envelopeDensePlan {
	p, _ := ctx.Value(envelopeDenseKey{}).(*envelopeDensePlan)
	return p
}

func newEnvelopeDense(raw string, sizes []int) (*envelopeDensePlan, error) {
	if raw == "" || raw == "0" {
		return nil, nil
	}
	if raw != "20" {
		return nil, fmt.Errorf("dense fixture supports only mean 20 findings per asset")
	}
	p := &envelopeDensePlan{Offsets: make([]int, len(sizes))}
	assets := 0
	for c, n := range sizes {
		p.Offsets[c] = assets
		for i := range n {
			p.Total += envelopeDenseCounts[(assets+i)%len(envelopeDenseCounts)]
		}
		assets += n
	}
	if assets%20 != 0 || p.Total != assets*20 {
		return nil, fmt.Errorf("dense asset count must be divisible by 20")
	}
	return p, nil
}

func (p *envelopeDensePlan) count(c, i int) int {
	return envelopeDenseCounts[(p.Offsets[c]+i)%len(envelopeDenseCounts)]
}

func envelopeDenseID(c, i, ordinal int) string {
	return fmt.Sprintf("dense-%04d-%08d-%03d", c, i, ordinal)
}

func envelopeDenseSeverity(i, revision int) finding.Severity {
	if i%100 == 1 && revision > 0 {
		return finding.SeverityCritical
	}
	return finding.SeverityHigh
}

func (p *envelopeDensePlan) findings(a asset.Asset, c, i, revision int, now time.Time, out []finding.Finding) []finding.Finding {
	for j := range p.count(c, i) {
		out = append(out, finding.Finding{ID: envelopeDenseID(c, i, j), Source: "envelope_dense", Type: "misconfiguration",
			Severity: envelopeDenseSeverity(i, revision), Title: "Synthetic observed configuration", ResourceID: a.ID, ResourceType: a.Type,
			Region: a.Region, CheckID: "dense-configuration-" + strconv.Itoa(j), DetectedAt: now})
	}
	return out
}

func (p *envelopeDensePlan) risk(c, i, wave int) uint8 {
	if p.count(c, i) == 0 {
		return 0
	}
	if wave >= 2 && i%100 == 1 {
		return 80
	}
	return 60
}

func envelopeDenseResource(c, i int, scope envelopeScope) string {
	if i == 0 {
		return scope.parentID()
	}
	id := envelopeID(c, i)
	if scope.Kind == "kubernetes" {
		return fmt.Sprintf("synthetic-cluster-%04d/pod/workloads/%s", c, id)
	}
	return id
}

func TestEnvelopeDenseDistribution(t *testing.T) {
	p, err := newEnvelopeDense("20", []int{23, 57, 20})
	require.NoError(t, err)
	require.Equal(t, 2000, p.Total)
	require.Equal(t, 300, p.count(0, 0))
	require.Zero(t, p.count(0, 19))
	require.Equal(t, 10, p.count(1, 0))
	require.Equal(t, uint8(80), p.risk(0, 1, 2))
	require.Equal(t, uint8(60), p.risk(0, 2, 2))
	require.Zero(t, p.risk(0, 19, 2))
	_, err = newEnvelopeDense("20", []int{21})
	require.Error(t, err)
	_, err = newEnvelopeDense("19", []int{20})
	require.Error(t, err)
	p, err = newEnvelopeDense("20", []int{1000000})
	require.NoError(t, err)
	require.Equal(t, 20000000, p.Total)
}

func TestEnvelopeDenseCollectorMatchesIndependentCursor(t *testing.T) {
	sizes := []int{23, 77}
	p, err := newEnvelopeDense("20", sizes)
	require.NoError(t, err)
	scopes, err := envelopeScopes(`{"aws":1,"kubernetes":1}`, 2)
	require.NoError(t, err)
	f, err := os.Create(filepath.Join(t.TempDir(), "trace.jsonl"))
	require.NoError(t, err)
	defer f.Close()
	c := envelopeCollector{dense: p, scopes: scopes, trace: &envelopeTrace{file: f, active: map[string]int{}, peak: map[string]int{}}}
	for mode := range 3 {
		c.mode.Store(int64(mode))
		for revision := range 2 {
			c.revision.Store(int64(revision))
			total := 0
			for scope, n := range sizes {
				out, err := c.Collect(t.Context(), map[string]string{"index": strconv.Itoa(scope), "resources": strconv.Itoa(n)})
				require.NoError(t, err)
				it := envelopeDenseCursor{scope: scope, end: n, offset: p.Offsets[scope]}
				for _, observed := range out.Findings {
					id, local := it.next()
					for mode != 0 && local == 1 && id != "" {
						id, local = it.next()
					}
					require.Equal(t, id, observed.ID)
					require.Equal(t, envelopeDenseResource(scope, local, scopes[scope]), observed.ResourceID)
					severity := "high"
					if local%100 == 1 && revision > 0 {
						severity = "critical"
					}
					require.Equal(t, severity, string(observed.Severity))
					total++
				}
				id, _ := it.next()
				require.Empty(t, id)
			}
			want := 2000
			if mode != 0 {
				want -= 70 // local1: global1 has60; global24 has10
			}
			require.Equal(t, want, total)
		}
	}
}
