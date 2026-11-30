//go:build integration

package jobs

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

func envelopeNativeCount(t *testing.T, ctx context.Context, graph *graphstore.Service, query string) int64 {
	t.Helper()
	result, err := graph.RunCypher(ctx, query, 10, 10)
	require.NoError(t, err)
	require.Len(t, result.Rows, 1)
	n, ok := result.Rows[0]["n"].(int64)
	require.True(t, ok, "native count must be a measured integer")
	return n
}

func envelopeVerifyNative(t *testing.T, ctx context.Context, graph *graphstore.Service, sizes []int, scopes []envelopeScope, wave int, baseline int64) int64 {
	t.Helper()
	var resources int64
	for _, n := range sizes {
		resources += int64(n)
	}
	if wave == 4 {
		resources -= int64(len(sizes))
	}
	nodes := envelopeNativeCount(t, ctx, graph, "MATCH (n) RETURN count(n) AS n")
	require.Equal(t, resources+baseline, nodes, "actual native nodes include baseline sentinels and schema rows")
	edges := envelopeNativeCount(t, ctx, graph, "MATCH ()-[e]->() RETURN count(e) AS n")
	crossEdges := 0
	for _, scope := range scopes {
		if scope.Kind == "kubernetes" && scope.CloudTarget >= 0 {
			crossEdges += 2
		}
	}
	require.Equal(t, resources-int64(len(sizes))+int64(crossEdges), edges)
	// ExecutesAs carries risk toward the role, never back toward the source.
	// Each workload must therefore retain its exact independently known base
	// contribution, including after changed findings and graph score refreshes.
	score := 60
	if wave >= 2 {
		score = 80
	}
	if plan := envelopeDense(ctx); plan != nil {
		envelopeVerifyDenseNative(t, ctx, graph, sizes, scopes, plan, wave)
	} else {
		wrongScores := envelopeNativeCount(t, ctx, graph, fmt.Sprintf(`MATCH (a:Asset)
 WHERE a.id STARTS WITH 'envelope-' AND a.id <> 'envelope-stable'
 AND ((a.id ENDS WITH '01' AND a.score <> %d) OR (NOT (a.id ENDS WITH '01') AND a.score <> 0))
 RETURN count(a) AS n`, score))
		require.Zero(t, wrongScores, "native workload scores must reflect the current derived generation")
	}
	counts, err := graph.RunCypher(ctx, "MATCH (a)-[e]->(r) RETURN r.id AS id, count(e) AS edges, count(DISTINCT a.id) AS sources", len(sizes)+10, len(sizes)+10)
	require.NoError(t, err)
	type totals struct{ edges, sources int64 }
	byTarget := map[string]totals{}
	for c, n := range sizes {
		target := envelopeID(c, 0)
		switch scopes[c].Kind {
		case "gcp":
			target = fmt.Sprintf("serviceAccount:envelope-%04d@synthetic.invalid", c)
		case "kubernetes":
			target = fmt.Sprintf("synthetic-cluster-%04d/namespace/workloads/serviceaccount/envelope", c)
		case "github":
			target = envelopeID(scopes[c].CloudTarget, 0)
		}
		want := int64(n - 1)
		if wave == 4 {
			want--
		}
		old := byTarget[target]
		old.edges += want
		old.sources += want
		byTarget[target] = old
		if scopes[c].Kind == "kubernetes" && scopes[c].CloudTarget >= 0 {
			target = fmt.Sprintf("serviceAccount:envelope-%04d@synthetic.invalid", scopes[c].CloudTarget)
			old = byTarget[target]
			old.edges += 2
			old.sources++
			byTarget[target] = old
		}
	}
	require.Len(t, counts.Rows, len(byTarget))
	for _, row := range counts.Rows {
		id, ok := row["id"].(string)
		require.True(t, ok)
		want, exists := byTarget[id]
		require.True(t, exists, id)
		require.Equal(t, want.edges, row["edges"], id)
		require.Equal(t, want.sources, row["sources"], id)
		delete(byTarget, id)
	}
	require.Empty(t, byTarget)
	return nodes
}

func envelopeVerifyFindings(t *testing.T, ctx context.Context, findings *finding.Service, sizes []int, scopes []envelopeScope, wave int) {
	t.Helper()
	ids := make([]string, 0, 500)
	wantResources := map[string]string{}
	deleted := map[string]bool{}
	verify := func() {
		got, err := findings.ByIDs(ctx, ids)
		require.NoError(t, err)
		require.Len(t, got, len(ids))
		for _, f := range got {
			require.Equal(t, wantResources[f.ID], f.ResourceID)
			require.Equal(t, deleted[f.ID], f.Resolved(), f.ID)
			severity := finding.SeverityHigh
			if wave >= 2 {
				severity = finding.SeverityCritical
			}
			require.Equal(t, severity, f.Severity, f.ID)
			delete(wantResources, f.ID)
			delete(deleted, f.ID)
		}
		require.Empty(t, wantResources)
		ids = ids[:0]
	}
	for c, n := range sizes {
		for i := 1; i < n; i += 100 {
			resource := envelopeID(c, i)
			if scopes[c].Kind == "kubernetes" {
				resource = fmt.Sprintf("synthetic-cluster-%04d/pod/workloads/%s", c, resource)
			}
			id := "finding-" + resource
			ids = append(ids, id)
			wantResources[id] = resource
			deleted[id] = wave == 4 && i == 1
			if len(ids) == 500 {
				verify()
			}
		}
	}
	if len(ids) > 0 {
		verify()
	}
}
