package graphstore

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Under set semantics the engine skips a partial match equal to an earlier
// one on its live slots (graphnative/dedupe.go). On the synthetic graph,
// where chains through hubs repeat states, each pattern's distinct rows must
// equal those of the same match with every row kept: a count(*) in the next
// projection forces that, before the same DISTINCT. The comparison reads
// the distinct rows themselves, not only their count.
func TestNativeDedupeMatchesKeepingEveryRow(t *testing.T) {
	if testing.Short() {
		t.Skip("loads the large synthetic graph")
	}
	assets, edges, sigs := syntheticGraph(11, 100, 200)
	eng, err := openNative(1024, 0)
	require.NoError(t, err)
	loadEngine(t, eng, assets, edges, sigs)
	rows := func(q string) []string {
		var out []string
		err := eng.ReadCypher(context.Background(), 30*time.Second*raceSlowdown, func(gq GraphQuerier) error {
			res, err := gq.QueryUntrusted(q, cypherResultBudget)
			if err != nil {
				return err
			}
			defer res.Close()
			for res.HasNext() {
				row, err := res.Next()
				if err != nil {
					return err
				}
				out = append(out, rowText(row))
			}
			return nil
		})
		require.NoError(t, err, q)
		sort.Strings(out)
		return out
	}
	for _, c := range []struct{ pattern, read string }{
		{"(a1:DataClass|Asset)<-[:ContainsData]-(n2:Asset)<-[]-(n3)-[*2..4]->(n5) WHERE n3.id STARTS WITH 'ec2_'", "a1.id, n5.id"},
		{"(a:Asset)<-[]-(b)<-[]-(c:Asset)", "a.id, c.id"},
		{"(a:Asset)-[]->(b)-[]->(c)-[]->(d)", "a.id, d.id"},
		{"(a:Asset)-[r]->(b)-[]->(c)", "r.via, c.id"},
		{"(a:Asset)-[]->(b)-[]->(c) WHERE b.id < c.id", "a.id"},
		{"(a:Asset)-[]->(b)-[]->(c)-[]->(d) WHERE a.id < d.id", "b.id"},
		{"(a:Asset)-[]->(b)-[]->(c)-[]->(d) WHERE a.score <> d.score", "c.id"},
		{"(a:Asset)-[]->(b), (b)-[*1..2]->(c)", "a.id, c.id"},
		{"(g:`Group`)-[*1..3]->(m)-[]->(x:Asset)", "g.id, x.id"},
		{"(a:Asset)-[*1..2]->(b)<-[]-(a)", "a.id, b.id"},
		{"(r:Repo)-[]->(x)<-[]-(y:Repo)", "r.id, y.id"},
	} {
		// The distinct rows are too many to return; their count and a
		// summary of their keys compare them.
		summary := " WITH " + dedupeKey(c.read) + " AS k RETURN count(*), min(k), max(k), sum(size(k))"
		dedup := "MATCH " + c.pattern + " WITH DISTINCT " + dedupeAliases(c.read) + summary
		kept := "MATCH " + c.pattern + " WITH " + dedupeAliases(c.read) + ", count(*) AS n WITH DISTINCT " + dedupeNames(c.read) + summary
		want := rows(kept)
		require.NotEmpty(t, want, kept)
		assert.Equal(t, want, rows(dedup), dedup)
	}
}

// dedupeAliases is "a.id, c.id" as "a.id AS a_id, c.id AS c_id";
// dedupeNames is the aliases alone.
func dedupeAliases(read string) string {
	var out []string
	for _, x := range strings.Split(read, ", ") {
		out = append(out, x+" AS "+strings.ReplaceAll(x, ".", "_"))
	}
	return strings.Join(out, ", ")
}

func dedupeNames(read string) string { return strings.ReplaceAll(read, ".", "_") }

// dedupeKey joins the aliases into one string per row.
func dedupeKey(read string) string {
	var out []string
	for _, x := range strings.Split(dedupeNames(read), ", ") {
		out = append(out, "coalesce(CAST("+x+" AS STRING), '-')")
	}
	return strings.Join(out, " + '|' + ")
}
