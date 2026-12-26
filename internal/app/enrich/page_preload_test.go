package enrich

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// batchEstate is pageEstate with asset.Service's batched safety-edge reads,
// counted as ClickHouse reads like the rest. failRows and failEdges make the
// batched reads fail.
type batchEstate struct {
	*pageEstate
	failRows, failEdges bool
}

func (e *batchEstate) ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error) {
	if e.failRows {
		e.count("by_ids")
		return nil, errors.New("clickhouse: too many simultaneous queries")
	}
	return e.pageEstate.ByIDs(ctx, ids)
}

func (e *batchEstate) EdgesOutTypesBatch(_ context.Context, srcIDs, types []string) ([]asset.Edge, error) {
	e.count("edges_out_types_batch")
	if e.failEdges {
		return nil, errors.New("clickhouse: timeout")
	}
	var out []asset.Edge
	for _, id := range srcIDs {
		for _, edge := range e.from[id] {
			for _, typ := range types {
				if edge.EdgeType == typ {
					out = append(out, edge)
				}
			}
		}
	}
	return out, nil
}

func (e *batchEstate) EdgesIntoTypesBatch(ctx context.Context, dstIDs, types []string) ([]asset.Edge, error) {
	e.count("edges_into_types_batch")
	if e.failEdges {
		return nil, errors.New("clickhouse: timeout")
	}
	// As asset.EdgesIntoTypesBatch: per id, ordered by src_id and edge type,
	// cut at graphschema.MaxDependentEdges+1.
	var out []asset.Edge
	for _, id := range dstIDs {
		var in []asset.Edge
		for _, typ := range types {
			edges, _ := e.fakeLineage.EdgesInto(ctx, id, typ)
			in = append(in, edges...)
		}
		slices.SortStableFunc(in, func(a, b asset.Edge) int {
			return cmp.Or(cmp.Compare(a.SrcID, b.SrcID), cmp.Compare(a.EdgeType, b.EdgeType))
		})
		out = append(out, in[:min(len(in), graphschema.MaxDependentEdges+1)]...)
	}
	return out, nil
}

// hostPage is n findings on each of m hosts, one host missing from inventory,
// in finding-id order as a production page is.
func hostPage(e *pageEstate, m, n int) []finding.Finding {
	var rows []finding.Finding
	for h := range m {
		id := fmt.Sprintf("i-%03d", h)
		if h > 0 {
			e.rows[id] = asset.Asset{ID: id, Type: "ec2_instance", AccountID: "1", Region: "eu-west-1", LastSeen: time.Now(),
				Tags: map[string]string{"env": "dev"}}
		}
		if h%3 == 0 {
			e.from[id] = append(e.from[id], asset.Edge{SrcID: id, DstID: "internet", EdgeType: "exposed_to_internet",
				Properties: map[string]string{"tier": "confirmed"}})
		}
		if h%4 == 0 {
			e.into[id] = append(e.into[id], asset.Edge{SrcID: "org/app", DstID: id, EdgeType: "deploys_to",
				Properties: map[string]string{"confidence": "high"}})
		}
		for i := range n {
			rows = append(rows, finding.Finding{ID: fmt.Sprintf("f-%03d-%d", h, i), Source: "cspm", Type: "misconfiguration",
				Severity: finding.SeverityMedium, CheckID: fmt.Sprintf("aws-ec2-%d", i), ResourceType: "ec2_instance", ResourceID: id})
		}
	}
	return rows
}

// assetReads is every read of an asset row: by id one at a time, or batched.
func assetReads(e *pageEstate) int { return e.reads["get"] + e.reads["by_ids"] }

func safetyEdgeReads(e *pageEstate) (perResource, batched int) {
	return e.reads["edges_out"] + e.reads["edges_into_types"] + e.reads["has_exposure_edge"],
		e.reads["edges_out_types_batch"] + e.reads["edges_into_types_batch"]
}

// N findings on M resources cost O(1) asset-row and safety-edge reads per
// page, not O(M): one ByIDs for the rows, one out-edge read and two in-edge
// reads for the safety signal, whatever the page holds. Every finding scores
// and classifies exactly as it does reading everything itself.
func TestEnrichBatch_ReadsAreConstantPerPage(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	for _, m := range []int{1, 8, 40} {
		t.Run(fmt.Sprintf("%d resources", m), func(t *testing.T) {
			before := newPageEstate()
			rows := hostPage(before, m, 3)
			reference := newPageService(before, now)
			want := make([]finding.Finding, len(rows))
			for i, f := range rows {
				p, err := reference.prepare(context.Background(), f, reference.scoringSources(context.Background(), []finding.Finding{f}))
				require.NoError(t, err)
				want[i] = p.finding
			}

			base := newPageEstate()
			hostPage(base, m, 3)
			e := &batchEstate{pageEstate: base}
			writer := &fakeFindingWriter{}
			svc := newPageService(base, now)
			svc.findings, svc.safety = writer, e
			_, err := svc.EnrichBatch(context.Background(), rows)
			require.NoError(t, err)

			got := map[string]finding.Enrichment{}
			for _, w := range writer.recorded {
				got[w.ID] = w
			}
			for _, f := range want {
				assert.Equal(t, finding.EnrichmentOf(f).SafetyClass, got[f.ID].SafetyClass, f.ID)
				assert.Equal(t, finding.EnrichmentOf(f).FixTarget, got[f.ID].FixTarget, f.ID)
				assert.Equal(t, finding.EnrichmentOf(f).Dependents, got[f.ID].Dependents, f.ID)
				assert.Equal(t, finding.EnrichmentOf(f).Environment, got[f.ID].Environment, f.ID)
			}
			assert.Equal(t, 1, assetReads(base), "one row read for the page: %v", base.reads)
			perResource, batched := safetyEdgeReads(base)
			assert.Zero(t, perResource, "no resource's safety edges are read on their own: %v", base.reads)
			assert.Equal(t, 3, batched, "one out-edge and two in-edge reads for the page")
			if m > 1 {
				assert.Greater(t, assetReads(before), m-1, "alone, every resource's row is read")
			}
		})
	}
}

// One finding alone is a page of one: its three typed out-edge reads are one.
func TestEnrich_OneFindingFoldsItsOutEdgeReads(t *testing.T) {
	base := newPageEstate()
	f := hostPage(base, 1, 1)[0]
	base.rows[f.ResourceID] = asset.Asset{ID: f.ResourceID, Type: "ec2_instance", LastSeen: time.Now()}
	e := &batchEstate{pageEstate: base}
	svc := newPageService(base, time.Now())
	svc.safety = e
	_, err := svc.Enrich(context.Background(), f)
	require.NoError(t, err)
	assert.Equal(t, 1, base.reads["edges_out_types_batch"])
	assert.Zero(t, base.reads["edges_out"]+base.reads["has_exposure_edge"])
}

// A failed batch read is every one of its resources' answer: unknown, never
// a clean zero, and never a per-resource retry storm against the store that
// just failed.
func TestEnrichBatch_FailedPageReadIsUnknownForEveryResource(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	t.Run("rows", func(t *testing.T) {
		base := newPageEstate()
		rows := hostPage(base, 6, 2)
		e := &batchEstate{pageEstate: base, failRows: true}
		writer := &fakeFindingWriter{}
		svc := newPageService(base, now)
		svc.findings, svc.safety = writer, e
		_, err := svc.EnrichBatch(context.Background(), rows)
		require.NoError(t, err)
		require.Len(t, writer.recorded, len(rows))
		for _, w := range writer.recorded {
			assert.Empty(t, w.Environment, "%s: an unread row has no environment", w.ID)
			assert.NotEqual(t, SafetySafe, w.SafetyClass, w.ID)
		}
		assert.Equal(t, 1, base.reads["by_ids"])
		assert.Zero(t, base.reads["get"], "no finding re-reads its row one by one")
	})
	t.Run("edges", func(t *testing.T) {
		base := newPageEstate()
		rows := hostPage(base, 6, 2)
		e := &batchEstate{pageEstate: base, failEdges: true}
		writer := &fakeFindingWriter{}
		svc := newPageService(base, now)
		svc.findings, svc.safety = writer, e
		_, err := svc.EnrichBatch(context.Background(), rows)
		require.NoError(t, err)
		require.Len(t, writer.recorded, len(rows))
		for _, w := range writer.recorded {
			assert.Empty(t, w.SafetyClass, "%s: unread dependents leave the class unknown", w.ID)
			assert.Zero(t, w.Dependents, w.ID)
		}
		perResource, _ := safetyEdgeReads(base)
		assert.Zero(t, perResource, "no finding re-reads its edges one by one")
	})
}

// A page whose context ended records nothing: no finding takes a cancelled
// read as its answer.
func TestPagePrime_KeepsNothingAfterCancel(t *testing.T) {
	prov := &pageEstate{}
	ctx, cancel := context.WithCancel(withPageMemo(context.Background()))
	cancel()
	pagePrime(ctx, prov, "get", "x", asset.Asset{ID: "stale"}, nil)
	live := withPageMemo(context.Background())
	pagePrime(live, prov, "get", "x", asset.Asset{ID: "x"}, nil)
	pagePrime(live, prov, "get", "x", asset.Asset{ID: "second"}, nil)
	a, err := pageRead(live, prov, "get", "x", nil, func() (asset.Asset, error) { return asset.Asset{}, errors.New("read") })
	require.NoError(t, err)
	assert.Equal(t, "x", a.ID, "the first answer stands and no read is made")
	calls := 0
	_, _ = pageRead(ctx, prov, "get", "x", nil, func() (asset.Asset, error) { calls++; return asset.Asset{}, nil })
	assert.Equal(t, 1, calls)
}
