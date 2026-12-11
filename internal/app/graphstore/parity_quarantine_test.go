package graphstore

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/vulngraph/vulngraph/internal/cypher"

	"github.com/stretchr/testify/require"
)

// The quarantine: divergences the harness found and nobody has fixed yet.
// Each gap has a minimal repro and the engine ADR 101 calls right. The
// generated-query test counts a divergence matching a gap as known instead of
// failing on it; TestEngineParity_Quarantine pins every repro so a fix is
// noticed. Fixing the executor is the gaps work's job, not the harness's:
// when a gap is fixed, delete its entry.

// parityGap is one known divergence.
type parityGap struct {
	name  string
	kinds []string       // the parityDiff kinds it shows as; nil for any
	match *regexp.Regexp // matched against the query, a newline and the diff
	// oracle, when set instead of match, decides from the engines whether a
	// divergence is this gap.
	oracle func(w *parityWorld, q string, params map[string]any) bool
	// repro is the minimal query, run in world on the caller-supplied
	// Cypher lane, or on the trusted lane with params when they are set.
	repro  string
	params map[string]any
	world  string
	// right is the engine whose answer ADR 101's contract keeps: "ladybug"
	// (the dialect is Ladybug's), "native" (a Ladybug bug the native engine
	// does not copy; the gap closes by deciding to keep the deviation).
	right string
}

var parityGaps = []parityGap{}

// parityDeviations are divergences decided in the native engine's favour
// (the maintainer's defaults for ADR 101): Ladybug bugs the native engine
// does not copy, and two answers where native keeps openCypher's (CONTAINS
// an empty string is true; label() of a NULL is NULL). The generated-query test counts a
// divergence matching one as known; TestEngineParity_Quarantine pins each
// repro so a Ladybug change is noticed.
var parityDeviations = []parityGap{
	{
		// Ladybug folds label(x) of a variable with one possible label to a
		// constant: an unaliased item is named after the label, and the value
		// is the label even when OPTIONAL MATCH left x NULL. The name is the
		// contract (Ladybug right); for the NULL value native's NULL is
		// openCypher's answer.
		name:  "label() of a NULL one-label variable is the label on Ladybug",
		kinds: []string{"rows", "order", "count", "membership"},
		match: regexp.MustCompile(`(?s)OPTIONAL MATCH.*label\(`),
		repro: "MATCH (a1:IamRole) OPTIONAL MATCH (a1)-[r2:AccessesSecret]->(n3:Asset) RETURN label(n3) AS c1", world: "synthetic",
		right: "native",
	},
	{
		name:  "Ladybug drops an undirected rel's inline property map when a WHERE is present",
		match: regexp.MustCompile(`(?s)-\[r?\d*:\w+ \{[^}]*\}\]-[^>].*WHERE`),
		repro: "MATCH (a1:`Group`)-[r2:MemberOf]-(n3)-[r4:GitHubWorkflowToken {execution: 'high'}]-(n5:Asset) WHERE n5.provider <> 'high' RETURN n3.id, n5.id",
		world: "synthetic", right: "native",
	},
	{
		// Ladybug answers false for x CONTAINS '' (STARTS WITH '' and ENDS
		// WITH '' are true); openCypher and the native engine answer true. An
		// empty UI search box sends exactly this, and the maintainer's default
		// keeps the standard answer.
		name:  "x CONTAINS '' is false on Ladybug",
		match: regexp.MustCompile(`CONTAINS ''`),
		repro: "MATCH (a1:K8sWorkload) WHERE a1.type CONTAINS '' RETURN count(*) AS n", world: "synthetic", right: "native",
	},
	{
		// Ladybug applies a WHERE inside a multi-hop MATCH wrongly, losing
		// rows or keeping rows it excludes (measured: 239 rows where its own
		// grouping counts 304; groups for r4.via values other than the one
		// the WHERE asks for). The oracle moves the WHERE into a WITH * that
		// follows the MATCH: when Ladybug's answer then equals native's, the
		// divergence is this bug.
		name:   "Ladybug misapplies a WHERE inside a multi-hop MATCH",
		kinds:  []string{"rows", "count", "membership", "order"},
		oracle: wherePushdownOracle,
		repro:  "MATCH (a1:PermissionSet)-[:GrantsAccessTo]->(n2:CloudAccount)<-[r3:GrantsAdmin]-(n4:PermissionSet)-[r5]->(n6) WHERE n4.name <> 'x' RETURN count(*) AS n",
		world:  "synthetic", right: "native",
	},
	{
		// ORDER BY a constant (label() of a one-label variable folds to
		// one) with SKIP returns no rows on Ladybug.
		name:  "ORDER BY a constant with SKIP returns nothing on Ladybug",
		kinds: []string{"count", "rows"},
		match: regexp.MustCompile(`(?s)ORDER BY label\(.*SKIP.*\nladybug 0 rows`),
		repro: "MATCH (a1:CloudAccount) RETURN a1.account_id AS c0 ORDER BY label(a1) DESC SKIP 2 LIMIT 5", world: "synthetic", right: "native",
	},
	{
		// SKIP 1 LIMIT 10 over a three-node chain of 277 rows returns 9 rows
		// on Ladybug; native returns 10.
		name:   "SKIP with LIMIT over a multi-hop MATCH returns too few rows on Ladybug",
		kinds:  []string{"count"},
		oracle: skipLimitShortOracle,
		repro:  "MATCH (a1:`Group`)-[r2:AssignedTo]->(n3:PermissionSet)-[r4:GrantsAccessTo]->(n5:CloudAccount) WHERE n5.account_id = '111' RETURN r2.provenance AS c1 ORDER BY coalesce(n5.id, 'none') SKIP 1 LIMIT 10",
		world:  "large", right: "native",
	},
}

// knownGap returns the gap a divergence of q in w matches, nil when none
// does.
func knownGap(w *parityWorld, q string, params map[string]any, d *parityDiff) *parityGap {
	for i := range len(parityGaps) + len(parityDeviations) {
		g := gapAt(i)
		if g.kinds != nil && !slices.Contains(g.kinds, d.kind) {
			continue
		}
		if g.match != nil && g.match.MatchString(q+"\n"+d.detail) || g.oracle != nil && g.oracle(w, q, params) {
			return g
		}
	}
	return nil
}

// gapAt indexes the open gaps, then the deviations.
func gapAt(i int) *parityGap {
	if i < len(parityGaps) {
		return &parityGaps[i]
	}
	return &parityDeviations[i-len(parityGaps)]
}

// skipLimitShortOracle: native returns exactly the LIMIT, Ladybug fewer,
// and Ladybug's own unlimited result has enough rows to fill the window.
func skipLimitShortOracle(w *parityWorld, q string, params map[string]any) bool {
	sh := analyseQuery(q)
	if !sh.skip || sh.finalLimit < 0 || sh.unlimited == "" {
		return false
	}
	ast, err := cypher.Parse(q)
	if err != nil {
		return false
	}
	skip, ok := lastProjection(ast).Skip.(*cypher.IntLit)
	if !ok {
		return false
	}
	untrusted := params == nil
	lb, nat := engineRunner(w.engs[0], params, untrusted), engineRunner(w.engs[1], params, untrusted)
	a, b, full := lb(q, false), nat(q, false), lb(sh.unlimited, true)
	return a.class == "ok" && b.class == "ok" && int64(len(b.rows)) == sh.finalLimit &&
		len(a.rows) < len(b.rows) && int64(len(full.rows)) >= skip.Value+sh.finalLimit
}

// wherePastWith moves the WHERE of q's first non-optional MATCH into a
// WITH * right after it, "" when q has none.
func wherePastWith(q string) string {
	moved := false
	out := rewrite(q, func(a *cypher.Query) {
		for i, c := range a.Head.Clauses {
			m, ok := c.(*cypher.Match)
			if !ok || m.Optional || m.Where == nil {
				continue
			}
			with := &cypher.With{Projection: &cypher.Projection{Items: &cypher.ProjectionItems{Star: true}}, Where: m.Where}
			m.Where = nil
			a.Head.Clauses = slices.Insert(a.Head.Clauses, i+1, cypher.Clause(with))
			moved = true
			return
		}
	})
	if !moved {
		return ""
	}
	return out
}

// wherePushdownOracle compares Ladybug running q with its WHERE moved past
// a WITH * against native running q as written.
func wherePushdownOracle(w *parityWorld, q string, params map[string]any) bool {
	if wherePastWith(q) == "" {
		return false
	}
	untrusted := params == nil
	base := engineRunner(w.engs[0], params, untrusted)
	ladybug := func(text string, full bool) parityResult {
		if moved := wherePastWith(text); moved != "" {
			text = moved
		}
		return base(text, full)
	}
	c := comparator{graph: w.graph}
	return c.compare(q, ladybug, engineRunner(w.engs[1], params, untrusted)) == nil
}

// TestEngineParity_Quarantine pins every gap's and deviation's repro: it
// must still diverge the way the entry says, so a fix (or a Ladybug change)
// fails here until the entry is deleted. With GRAPH_PARITY_QUARANTINE=strict
// it asserts parity for the open gaps instead (the gaps work's to-do list);
// a deviation stays pinned either way.
func TestEngineParity_Quarantine(t *testing.T) {
	strict := os.Getenv("GRAPH_PARITY_QUARANTINE") == "strict"
	worlds := map[string]*parityWorld{}
	for _, w := range parityWorlds(t) {
		worlds[w.name] = w
	}
	for i := range len(parityGaps) + len(parityDeviations) {
		g := gapAt(i)
		deviation := i >= len(parityGaps)
		t.Run(g.name, func(t *testing.T) {
			w := worlds[g.world]
			if w == nil && testing.Short() {
				t.Skipf("world %s is not built under -short", g.world)
			}
			require.NotNil(t, w, "world %s", g.world)
			c := comparator{graph: w.graph}
			untrusted := g.params == nil
			d := c.compare(g.repro, engineRunner(w.engs[0], g.params, untrusted), engineRunner(w.engs[1], g.params, untrusted))
			if strict && !deviation {
				require.Nil(t, d, "open gap (%s is right): %s", g.right, d)
				return
			}
			require.NotNil(t, d, "the divergence is gone: delete its entry")
			require.Same(t, g, knownGap(w, g.repro, g.params, d), "the repro diverges differently now: %s", d)
		})
	}
}
