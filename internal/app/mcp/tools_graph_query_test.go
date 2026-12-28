package mcp

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

func TestFilterWarnings(t *testing.T) {
	const (
		exposedQ   = "MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'}) WHERE a.type = 'ec2_instance' RETURN a, r"
		everyTierQ = "MATCH (a:Asset)-[r:ExposedToInternet]->(:Asset {id: 'internet'}) WHERE a.type = 'ec2_instance' RETURN a, r"
		bare       = "MATCH (n:Asset) WHERE n.type = 'ec2_instance' RETURN n"
	)
	for _, tc := range []struct {
		name, question, query string
		want                  int
	}{
		{"no filter in the question", "which ec2 instances exist", `{"seed":{"types":["ec2_instance"]}}`, 0},

		// Exposure: the exposure rels and the internet sentinel apply it at
		// every tier; the exposed flag applies it at the confirmed tier only,
		// which only a question about confirmed exposure asks for.
		{"exposure dropped from a spec", "Which EC2 instances are directly exposed to the internet?", `{"seed":{"types":["ec2_instance"]}}`, 1},
		{"exposure dropped from cypher", "which EC2 instances are exposed to the internet", bare, 1},
		{"exposure applied by the rel", "which EC2 instances are exposed to the internet", everyTierQ, 0},
		{"exposure kept to the confirmed tier by flag and rel", "which EC2 instances are exposed to the internet", exposedQ, 1},
		{"exposure kept to the confirmed tier by the flag alone", "internet-facing assets", "MATCH (a:Asset) WHERE a.exposed = 1 RETURN a", 1},
		{"a confirmed question takes the flag", "assets with confirmed internet exposure", "MATCH (a:Asset) WHERE a.exposed = 1 RETURN a", 0},

		// World-open ingress: only an exposure edge's via says a rule is open to
		// every address; no security group has an edge to the internet.
		{"world-open dropped", "Security groups open to 0.0.0.0/0", "MATCH (sg:Asset {type: 'security_group'})-[:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN sg", 1},
		{"world-open applied by the via", "Security groups open to 0.0.0.0/0",
			"MATCH (a:Asset)-[e:ExposedToInternet]->(:Asset {id: 'internet'}) WHERE e.via IN ['aws_sg_world_open', 'azure_nsg_world_open', 'gcp_firewall_open', 'aws_lb_listener_world_open'] RETURN a", 0},
		{"exposure applied by the sentinel", "assets reachable from the internet", "MATCH (i:Asset {id: 'internet'})<-[r]-(a) RETURN a", 0},
		{"exposure applied by a k8s rel", "exposed workloads", "MATCH (w)-[:ExposedToInternetK8sWorkload]->(i) RETURN w", 0},
		{"exposure applied in a spec traversal", "exposed instances", `{"seed":{"types":["ec2_instance"]},"traverse":[{"edge_types":["ExposedToInternet"]}]}`, 0},
		{"exposed_secret is not the exposed flag", "which EC2 instances are exposed to the internet",
			"MATCH (a:Asset)-[:HoldsSecret]->(s:Asset {type: 'exposed_secret'}) RETURN a", 1},
		{"internet_gateway is not the internet sentinel", "assets exposed to the internet",
			"MATCH (a:Asset {type: 'internet_gateway'}) RETURN a", 1},
		{"an internet gateway question states no exposure filter", "which VPCs have an internet gateway",
			"MATCH (g:Asset {type: 'internet_gateway'}) RETURN g", 0},
		{"an exposed-secrets question states no exposure filter", "which workloads hold exposed secrets",
			"MATCH (a:Asset)-[:HoldsSecret]->(s:Asset) RETURN a, s", 0},

		// KEV: the has_kev flag applies it.
		{"kev dropped", "show KEV assets", "MATCH (n:Asset) RETURN n", 1},
		{"kev applied", "show known exploited assets", "MATCH (n:Asset) WHERE n.has_kev = 1 RETURN n", 0},
		{"kev in a type name is not the flag", "actively exploited packages", "MATCH (n:Asset {type: 'has_kev_report'}) RETURN n", 1},

		// Encryption: the encrypted property applies it.
		{"encryption dropped", "unencrypted databases", "MATCH (n:Asset) WHERE n.type = 'rds_instance' RETURN n", 1},
		{"encryption applied", "unencrypted databases", "MATCH (n:Asset) WHERE n.encrypted = 0 AND n.type = 'rds_instance' RETURN n", 0},
		{"encryption applied, any spelling", "which buckets are not encrypted", "MATCH (b:Asset {encrypted: 0}) RETURN b", 0},

		{"two dropped", "unencrypted buckets exposed to the internet", "MATCH (n:Asset) WHERE n.type = 's3_bucket' RETURN n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Len(t, filterWarnings(tc.question, filterTextOf(tc.query)), tc.want)
		})
	}
}

// filterTextOf is what graph_query hands filterWarnings: a spec's JSON whole,
// a Cypher query's filtering clauses.
func filterTextOf(query string) string {
	if strings.HasPrefix(query, "{") {
		return query
	}
	return explore.CypherFilterText(query)
}

// Every phrasing of a filter states it: question terms are word stems, so an
// exposure question warns however it is worded unless the query applies it.
func TestFilterWarnings_QuestionStems(t *testing.T) {
	const bare = "MATCH (n:Asset) WHERE n.type = 'ec2_instance' RETURN n"
	for _, q := range []string{
		"internet-accessible instances", "instances reachable from internet", "internet reachable instances",
		"instances that face the internet", "list the exposures", "publicly accessible instances", "exposed instances",
	} {
		require.Len(t, filterWarnings(q, explore.CypherFilterText(bare)), 1, q)
		require.Empty(t, filterWarnings(q, explore.CypherFilterText("MATCH (n:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN n")), q)
	}
	for _, q := range []string{"unencrypted volumes", "encryption at rest", "which disks are encrypted"} {
		require.Len(t, filterWarnings(q, explore.CypherFilterText(bare)), 1, q)
	}
	for _, q := range []string{"KEV findings", "exploited packages"} {
		require.Len(t, filterWarnings(q, explore.CypherFilterText(bare)), 1, q)
	}
	for _, q := range []string{"VPCs with an internet gateway", "workloads holding exposed secrets", "which public repos deploy here"} {
		require.Empty(t, filterWarnings(q, explore.CypherFilterText(bare)), q)
	}
}

// Evidence counts only where it filters: a property returned or sorted on
// applies nothing.
func TestCypherFilterText_OnlyMatchAndWhereFilter(t *testing.T) {
	for _, tc := range []struct {
		name, query string
		warns       bool
	}{
		{"flag only returned", "MATCH (a:Asset) RETURN a.exposed, a", true},
		{"flag only sorted on", "MATCH (a:Asset) RETURN a ORDER BY a.exposed DESC", true},
		{"flag carried through WITH", "MATCH (a:Asset) WITH a, a.exposed AS e RETURN a", true},
		{"flag in WHERE", "MATCH (a:Asset) WHERE a.exposed = 1 RETURN a", false},
		{"flag in the pattern", "MATCH (a:Asset {exposed: 1}) RETURN a", false},
		{"rel in an OPTIONAL MATCH", "MATCH (a:Asset) OPTIONAL MATCH (a)-[:ExposedToInternet]->(i) RETURN a", false},
		{"WHERE after WITH filters", "MATCH (a:Asset) WITH a WHERE a.exposed = 1 RETURN a", false},
		{"a string literal is not a clause", "MATCH (n:Asset) RETURN n, 'where n.exposed' AS s", true},
		{"a double-quoted literal is not a clause", `MATCH (n:Asset) RETURN n, "where n.exposed = 1" AS s`, true},
		{"a backtick name is not a clause", "MATCH (n:Asset) RETURN n.`where exposed` AS s", true},
		{"a line comment is not a clause", "MATCH (n:Asset) RETURN n // where n.exposed = 1", true},
		{"a block comment is not a clause", "MATCH (n:Asset) /* where n.exposed = 1 */ RETURN n", true},
		{"a subquery in RETURN is projection", "MATCH (n:Asset) RETURN n, EXISTS { MATCH (n)-[:ExposedToInternet]->() } AS e", true},
		{"a subquery in WITH is projection", "MATCH (n:Asset) WITH n, COUNT { MATCH (n)-[:ExposedToInternet]->() } AS c RETURN n", true},
		{"a subquery in WHERE filters", "MATCH (n:Asset) WHERE EXISTS { MATCH (n)-[:ExposedToInternet]->() } RETURN n", false},
		{"a comment beside a real filter", "MATCH (n:Asset) // just the exposed ones\nWHERE n.exposed = 1 RETURN n", false},
		{"the internet literal in a pattern survives masking", "MATCH (n:Asset)-[r]->(:Asset {id: 'internet'}) RETURN n", false},
		{"an escaped quote does not end the literal", `MATCH (n:Asset) RETURN n, 'it\'s where n.exposed' AS s`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A confirmed question, so the flag is its whole filter.
			got := filterWarnings("confirmed exposed instances", explore.CypherFilterText(tc.query))
			require.Equal(t, tc.warns, len(got) == 1)
		})
	}
}

// A spec cannot filter seeds by a property: even one that traverses the
// exposure edge returns every seed it matched, so it is still warned about.
func TestSpecWarnings_ATraversalIsNotAFilter(t *testing.T) {
	q := "which ec2 instances are exposed to the internet"
	seedOnly := explore.GraphQuerySpec{Seed: explore.NodeMatch{Types: []string{"ec2_instance"}}}
	require.Len(t, specWarnings(q, seedOnly), 1)
	traversed := seedOnly
	traversed.Traverse = []explore.Traverse{{EdgeTypes: []string{"ExposedToInternet"}}}
	w := specWarnings(q, traversed)
	require.Len(t, w, 1)
	require.Contains(t, w[0], "every seed")
	require.Empty(t, specWarnings("which ec2 instances exist", seedOnly))
}

// pathGraph translates to a fixed spec, or fails it with specErr, and answers
// the Cypher path with a fixed query.
type pathGraph struct {
	fakeGraph
	specErr error
	runErr  error
	cypher  string
}

func (g pathGraph) Translate(ctx context.Context, nl string) (explore.GraphQuerySpec, error) {
	if g.specErr != nil {
		return explore.GraphQuerySpec{}, g.specErr
	}
	return g.fakeGraph.Translate(ctx, nl)
}

func (g pathGraph) Run(ctx context.Context, spec explore.GraphQuerySpec) (explore.Result, error) {
	if g.runErr != nil {
		return explore.Result{}, g.runErr
	}
	return g.fakeGraph.Run(ctx, spec)
}

func (g pathGraph) TranslateAndRunCypher(context.Context, explore.CypherRunner, string, int, int) (explore.Result, explore.CypherTranslation, error) {
	return explore.Result{Nodes: []explore.Node{{ID: "i-2"}}}, explore.CypherTranslation{Cypher: g.cypher}, nil
}

type noopCypher struct{}

func (noopCypher) RunCypher(context.Context, string, int, int) (explore.Result, error) {
	return explore.Result{}, nil
}

// Every graph_query answer says which path produced it and carries the query
// that ran, with a warning when the question's filter is not in it.
func TestGraphQuery_ReturnsWhatRan(t *testing.T) {
	const exposed = "Which EC2 instances are directly exposed to the internet?"
	call := func(g GraphExplorer) map[string]any {
		t.Helper()
		h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, g, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{}).WithAssetSummary(typeSummary{})
		return fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": exposed}))
	}

	bfs := call(pathGraph{})
	require.Equal(t, pathSpec, bfs["translation_path"])
	require.Equal(t, []any{"ec2_instance"}, bfs["spec"].(map[string]any)["seed"].(map[string]any)["types"])
	require.NotContains(t, bfs, "cypher")
	require.Len(t, bfs["warnings"], 1, "the spec dropped the exposure filter")
	require.Len(t, bfs["nodes"], 1)

	for name, g := range map[string]pathGraph{
		"no spec":         {specErr: explore.ErrNoSeed, cypher: "MATCH (a:Asset)-[r:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN a, r"},
		"spec found none": {runErr: explore.ErrNoSeed, cypher: "MATCH (a:Asset)-[r:ExposedToInternet]->(:Asset {id: 'internet'}) RETURN a, r"},
	} {
		t.Run(name, func(t *testing.T) {
			out := call(g)
			require.Equal(t, pathCypher, out["translation_path"])
			require.Equal(t, g.cypher, out["cypher"])
			require.NotEmpty(t, out["spec_skipped"])
			require.NotContains(t, out, "spec")
			require.NotContains(t, out, "warnings", "the cypher applies the exposure filter")
		})
	}

	dropped := call(pathGraph{specErr: explore.ErrNoSeed, cypher: "MATCH (a:Asset) WHERE a.type = 'ec2_instance' RETURN a"})
	require.Len(t, dropped["warnings"], 1)
}

// A query carrying the placeholder delimiters itself cannot index past the
// literal table, and a keyword after a dot is a property, not a clause.
func TestCypherFilterText_HostileInput(t *testing.T) {
	require.NotPanics(t, func() { explore.CypherFilterText("MATCH (n) WHERE n.x = 1 \x0199\x02") })
	require.NotPanics(t, func() { explore.CypherFilterText("MATCH (n) WHERE n.x = '\x0199999999999999999999999\x02'") })
	require.NotContains(t, explore.CypherFilterText("MATCH (n:Host) RETURN n.where, n.exposed"), "exposed",
		"n.where is a property in RETURN, not a WHERE clause")
	require.Contains(t, explore.CypherFilterText("MATCH (n:Host) WHERE n.exposed = true RETURN n"), "exposed")
}

// adminGraph answers on the Cypher path with an admin query and the
// unconfirmed admins the explore service counted.
type adminGraph struct {
	pathGraph
	unconfirmed *explore.AdminUnconfirmed
}

func (g adminGraph) TranslateAndRunCypher(context.Context, explore.CypherRunner, string, int, int) (explore.Result, explore.CypherTranslation, error) {
	return explore.Result{}, explore.CypherTranslation{
		Cypher:           "MATCH (r:IamRole) WHERE r.admin_known = 1 AND r.is_admin = 1 RETURN r",
		AdminUnconfirmed: g.unconfirmed,
	}, nil
}

// An admin answer warns how many principals the identity census counts as
// unconfirmed admins, by its reasons, and never counts them as admin.
func TestGraphQuery_AdminAnswerNamesUnconfirmedAdmins(t *testing.T) {
	call := func(g GraphExplorer) map[string]any {
		t.Helper()
		h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, g, noopCypher{}, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{})
		return fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": "which roles are admin"}))
	}
	noSpec := pathGraph{specErr: explore.ErrNoSeed}
	censusThree := explore.AdminUnconfirmed{Known: true, AdminCounts: explore.AdminCounts{Unconfirmed: map[string]int{"scps_unread": 2, "grant_unresolved": 1}}}
	out := call(adminGraph{pathGraph: noSpec, unconfirmed: &censusThree})
	require.Equal(t, []any{censusThree.Note()}, out["warnings"])
	require.Contains(t, out["warnings"].([]any)[0], "the identity census counts 3 AWS roles and users whose policies grant admin while their admin is unconfirmed (scps_unread 2, grant_unresolved 1)")

	out = call(adminGraph{pathGraph: noSpec, unconfirmed: &explore.AdminUnconfirmed{Known: true}})
	require.NotContains(t, out, "warnings", "none unconfirmed: nothing to add")

	out = call(adminGraph{pathGraph: noSpec, unconfirmed: &explore.AdminUnconfirmed{}})
	require.Len(t, out["warnings"], 1)
	require.Contains(t, out["warnings"].([]any)[0], "could not be read")
}

type rdsSummary struct{}

func (rdsSummary) Summary(context.Context) (asset.Summary, error) {
	return asset.Summary{ByType: map[string]int{"rds_instance": 51, "rds_cluster": 20}}, nil
}

// A translation that answers with another type than the question names says
// so, and compares the asked type with the inventory: 51 rds_instance nodes
// are not the estate's rds clusters.
func TestGraphQuery_SubstitutedTypeIsFlagged(t *testing.T) {
	call := func(cypher string) map[string]any {
		t.Helper()
		cy := &perTypeCypher{loaded: map[string]int64{"rds_instance": 51, "rds_cluster": 0}}
		h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, pathGraph{specErr: explore.ErrNoSeed, cypher: cypher}, cy, nil, &fakeSuppress{}, nil, nil, nil).
			WithLimits(unlimited{}, unlimited{}).WithAssetSummary(rdsSummary{})
		return fencedBody(t, callTool(t, viewerCtx(), h, "graph_query", map[string]any{"question": "how many rds clusters are there"}))
	}
	out := call("MATCH (a:Asset {type: 'rds_instance'}) RETURN count(a) AS rds_count")
	w := out["warnings"].([]any)
	require.Len(t, w, 2)
	require.Contains(t, w[0], "the question names rds_cluster, but the query filters on rds_instance instead")
	require.Contains(t, w[1], "the graph holds 0 of the inventory's 20 rds_cluster assets")

	out = call("MATCH (a:Asset {type: 'rds_cluster'}) RETURN count(a) AS c")
	w = out["warnings"].([]any)
	require.Len(t, w, 1, "the asked type kept: only the coverage caveat")
	require.Contains(t, w[0], "the graph holds 0 of the inventory's 20 rds_cluster assets")
}
