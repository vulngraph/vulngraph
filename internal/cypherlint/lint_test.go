package cypherlint

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func codes(issues []Issue) []string {
	out := []string{}
	for _, is := range issues {
		out = append(out, is.Code)
	}
	return out
}

func TestLint(t *testing.T) {
	tests := []struct {
		name  string
		q     string
		codes []string
		hint  string // substring of the first issue's hint
	}{
		// Clean queries: the linter must stay silent.
		{"exposed assets", "MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'}) WHERE a.score >= 61 RETURN a, r LIMIT 5", nil, ""},
		{"reverse arrow written correctly", "MATCH (r:IamRole)<-[:ExecutesAs]-(a:Asset) RETURN a LIMIT 1", nil, ""},
		{"alternation where one type fits", "MATCH (a:Asset)-[:ExecutesAs|HasRole]->(r:IamRole) RETURN a LIMIT 1", nil, ""},
		{"quoted Group", "MATCH (g:`Group`)-[:AssignedTo]->(ps:PermissionSet) RETURN g.name AS grp LIMIT 5", nil, ""},
		{"case-insensitive names", "MATCH (a:asset)-[:exposedtointernet]->(b:ASSET) RETURN a.Score LIMIT 1", nil, ""},
		{"unbound variable property", "MATCH (n) WHERE n.whatever = 1 RETURN n LIMIT 1", nil, ""},
		{"alias is not checked", "MATCH (a:Asset) WITH a.score AS s, a AS b RETURN b.nope LIMIT 1", nil, ""},
		{"list comprehension variable", "MATCH p=(a:Asset)-[:Accesses*1..3]->(b:Asset) RETURN [a IN nodes(p) | a.nope] LIMIT 1", nil, ""},
		{"conflicting bindings are ambiguous", "MATCH (a:Asset) RETURN a UNION MATCH (a:IamRole) RETURN a.trust_entry, a.nope LIMIT 1", nil, ""},
		{"variable-length range", "MATCH (a:IamRole)-[:CanAssume*1..3]->(b:IamRole) RETURN a, b LIMIT 1", nil, ""},
		{"undirected rel skips direction", "MATCH (r:IamRole)-[:ExecutesAs]-(a:Asset) RETURN a LIMIT 1", nil, ""},
		{"bracketless rel", "MATCH (a:Asset)-->(b) RETURN b LIMIT 1", nil, ""},
		{"function call parens", "MATCH (a:Asset) RETURN count(DISTINCT a) AS n, labels(a) AS l", nil, ""},
		{"label in a string", "MATCH (a:Asset) WHERE a.name = ':Package' RETURN a LIMIT 1", nil, ""},
		{"label in a comment", "MATCH (a:Asset) // (x:Nope)\nRETURN a LIMIT 1", nil, ""},
		{"rel property", "MATCH (r:Repo)-[f:FederatedAccess]->(i:IamRole) WHERE f.trust_type = 'github_oidc' RETURN r LIMIT 1", nil, ""},
		{"rel var over two types", "MATCH (a:Asset)-[x:ExecutesAs|HasRole]->(r:IamRole) WHERE x.via <> '' RETURN a LIMIT 1", nil, ""},
		{"flag compared to 1", "MATCH (a:Asset) WHERE a.has_kev = 1 RETURN a LIMIT 1", nil, ""},
		{"internal property", "MATCH (a:Asset) RETURN a._id LIMIT 1", nil, ""},
		{"parameter", "MATCH (a:Asset {id: $id}) RETURN a LIMIT 1", nil, ""},
		{"label predicate in WHERE", "MATCH (a) WHERE a:Asset RETURN a LIMIT 1", nil, ""},
		{"unknown endpoint skips direction", "MATCH (x)-[:ExecutesAs]->(r:IamRole) RETURN x LIMIT 1", nil, ""},
		{"exists subquery", "MATCH (a:Asset) WHERE NOT EXISTS { MATCH (a)-[:ProtectedBy]->(:Asset) } RETURN a LIMIT 1", nil, ""},

		// Labels.
		{"unknown label with suggestion", "MATCH (a:Assett) RETURN a LIMIT 1", []string{CodeUnknownLabel}, "did you mean Asset?"},
		{"unknown label no suggestion", "MATCH (a:EC2Instance) RETURN a LIMIT 1", []string{CodeUnknownLabel}, "queryable labels: Asset"},
		{"asset type as a label", "MATCH (a:EC2Instance) RETURN a LIMIT 1", []string{CodeUnknownLabel}, "write (n:Asset {type: 'ec2_instance'})"},
		{"identity type as a label", "MATCH (r:Role) RETURN r LIMIT 1", []string{CodeUnknownLabel}, "write (n:IamRole {type: 'iam_role'})"},
		{"acronym type as a label", "MATCH (r:IAMUser) RETURN r LIMIT 1", []string{CodeUnknownLabel}, "write (n:IamRole {type: 'iam_user'})"},
		{"k8s type as a label", "MATCH (p:Pod) RETURN p LIMIT 1", []string{CodeUnknownLabel}, "write (n:K8sWorkload {type: 'k8s_pod'})"},
		{"bare Group", "MATCH (g:Group) RETURN g LIMIT 1", []string{CodeReservedLabel}, "`Group`"},
		{"Package label", "MATCH (p:Package) RETURN p LIMIT 1", []string{CodeOnDemandOnly}, "package named query"},
		{"Package in WHERE", "MATCH (p) WHERE p:Package RETURN p LIMIT 1", []string{CodeOnDemandOnly}, ""},
		{"RunsPackage rel", "MATCH (a:Asset)-[:RunsPackage]->(p) RETURN a LIMIT 1", []string{CodeOnDemandOnly}, ""},
		{"DependsOn in alternation", "MATCH (r:Repo)-[:DeploysTo|DependsOn]->(x) RETURN r LIMIT 1", []string{CodeOnDemandOnly}, ""},

		// Rels.
		{"unknown rel with suggestion", "MATCH (a:Asset)-[:ExposedToInternt]->(b:Asset) RETURN a LIMIT 1", []string{CodeUnknownRel}, "did you mean ExposedToInternet?"},
		{"unknown rel no suggestion", "MATCH (a:Asset)-[:Zzz]->(b:Asset) RETURN a LIMIT 1", []string{CodeUnknownRel}, "relationships Asset→Asset: "},
		{"unknown rel lists the endpoints' rels", "MATCH (w:Asset)-[:RUNS]->(i:Asset) RETURN w LIMIT 1", []string{CodeUnknownRel}, "RunsImageAsset (Asset→Asset)"},
		{"unknown rel against the arrow", "MATCH (r:Repo)<-[:Zzz]-(w:K8sWorkload) RETURN r LIMIT 1", []string{CodeUnknownRel}, "DefinedInK8sWorkload (K8sWorkload→Repo)"},
		{"unknown rel with no pinned endpoint", "MATCH (a)-[:Zzz]->(b) RETURN a LIMIT 1", []string{CodeUnknownRel}, "loaded relationships: "},
		{"close rel names the endpoints' rels too", "MATCH (a:Asset)-[:ExposedToInternt]->(b:Asset) RETURN a LIMIT 1", []string{CodeUnknownRel}, "relationships Asset→Asset: "},
		{"unloaded rel names its reason", "MATCH (a:Asset)-[:PeeredWith]->(b:Asset) RETURN a LIMIT 1", []string{CodeUnloadedRel}, "bfs_only"},
		{"wrong direction", "MATCH (r:IamRole)-[:ExecutesAs]->(a:Asset) RETURN a LIMIT 1", []string{CodeWrongDirection}, "reverse the arrow"},
		{"wrong direction via binding", "MATCH (r:IamRole), (a:Asset) MATCH (r)<-[:HasRole]-(a), (r)-[:HasRole]->(a) RETURN a LIMIT 1", []string{CodeWrongDirection}, ""},
		{"endpoint mismatch suggests the split", "MATCH (w:K8sWorkload)-[:ExecutesAs]->(r:IamRole) RETURN w LIMIT 1", []string{CodeEndpointMismatch}, "ExecutesAsK8sWorkload"},
		{"endpoint mismatch through a bound var", "MATCH (repo:Repo)-[:DeploysTo]->(app:K8sWorkload) MATCH (app)-[:ExposedToInternet]->(:Asset {id:'internet'}) RETURN repo LIMIT 1", []string{CodeEndpointMismatch}, "ExposedToInternetK8sWorkload"},
		{"alternation where some members cannot bind", "MATCH (e:Asset)-[:ExecutesAs|HasRole|Accesses]->(r:Asset) RETURN r LIMIT 1", []string{CodeEndpointMismatch, CodeEndpointMismatch}, "relax the IamRole label"},
		{"variable-length alternation skips the per-member check", "MATCH (e:Asset)-[:ExecutesAs|Accesses*1..3]->(r:Asset) RETURN r LIMIT 1", nil, ""},
		{"alternation where none fits", "MATCH (g:`Group`)-[:GrantsAdmin|GrantsAccessTo]->(c:CloudAccount) RETURN g LIMIT 1", []string{CodeEndpointMismatch}, "no loaded relationship runs Group→CloudAccount"},

		// Properties.
		{"unknown node property", "MATCH (a:Asset) WHERE a.risk > 50 RETURN a LIMIT 1", []string{CodeUnknownProperty}, "Asset properties:"},
		{"unknown property with suggestion", "MATCH (a:Asset) RETURN a.scor LIMIT 1", []string{CodeUnknownProperty}, "did you mean score?"},
		{"unknown property lists the label's", "MATCH (a:Asset) RETURN a.scor LIMIT 1", []string{CodeUnknownProperty}, "Asset properties: id, name, type"},
		{"unknown map key", "MATCH (r:Repo {visibility: 'public'}) RETURN r LIMIT 1", []string{CodeUnknownProperty}, ""},
		{"map key via binding", "MATCH (r:IamRole) MATCH (r {exposd: 1}) RETURN r LIMIT 1", []string{CodeUnknownProperty}, "did you mean exposed?"},
		{"unknown rel property", "MATCH (r:Repo)-[f:FederatedAccess]->(i:IamRole) RETURN f.nope LIMIT 1", []string{CodeUnknownProperty}, "FederatedAccess properties:"},
		{"prop on another label", "MATCH (r:Repo) RETURN r.score LIMIT 1", []string{CodeUnknownProperty}, ""},

		// Flags.
		{"flag = true", "MATCH (a:Asset) WHERE a.exposed = true RETURN a LIMIT 1", []string{CodeFlagComparedToBool}, "use = 1"},
		{"flag <> false", "MATCH (a:Asset) WHERE a.has_kev <> FALSE RETURN a LIMIT 1", []string{CodeFlagComparedToBool}, ""},
		{"true = flag", "MATCH (a:Asset) WHERE true = a.toxic_combo RETURN a LIMIT 1", []string{CodeFlagComparedToBool}, ""},
		{"flag in map", "MATCH (p:PermissionSet {grants_admin: true}) RETURN p LIMIT 1", []string{CodeFlagComparedToBool}, ""},
		{"non-flag = true is not a flag issue", "MATCH (a:Asset) WHERE a.name = true RETURN a LIMIT 1", nil, ""},

		// Lexing.
		{"unterminated string", "MATCH (a:Asset) WHERE a.name = 'x RETURN a", []string{CodeUnterminated}, ""},

		// Several issues, ordered by position.
		{"ordered issues", "MATCH (g:Group)-[:Zzz]->(p:Package) RETURN g.nope", []string{CodeReservedLabel, CodeUnknownRel, CodeOnDemandOnly, CodeUnknownProperty}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			issues := Lint(tt.q)
			want := tt.codes
			if want == nil {
				want = []string{}
			}
			require.Equal(t, want, codes(issues), Summary(issues))
			if tt.hint != "" {
				assert.Contains(t, issues[0].Hint, tt.hint)
			}
			for _, is := range issues {
				assert.NotEmpty(t, is.Message)
				assert.GreaterOrEqual(t, is.Line, 1)
				assert.GreaterOrEqual(t, is.Col, 1)
			}
		})
	}
}

func TestIssuePosition(t *testing.T) {
	q := "MATCH (a:Asset)\nWHERE a.nope = 1\nRETURN a LIMIT 1"
	issues := Lint(q)
	require.Len(t, issues, 1)
	assert.Equal(t, strings.Index(q, "nope"), issues[0].Pos)
	assert.Equal(t, 2, issues[0].Line)
	assert.Equal(t, 9, issues[0].Col)
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name  string
		q     string
		ok    bool
		codes []string
	}{
		{"good", "MATCH (a:Asset) RETURN a LIMIT 1", true, []string{}},
		{"empty", "  ", false, []string{CodeEmptyQuery}},
		{"write", "MATCH (a:Asset) DETACH DELETE a", false, []string{CodeNotReadOnly}},
		{"two statements", "MATCH (a:Asset) RETURN a; MATCH (b) RETURN b", false, []string{CodeNotReadOnly}},
		{"write and schema", "MATCH (a:Nope) SET a.x = 1", false, []string{CodeNotReadOnly, CodeUnknownLabel}},
		{"schema only", "MATCH (a:Asset)-[:PeeredWith]->(b) RETURN a LIMIT 1", false, []string{CodeUnloadedRel}},
		// Validate and run agree: the run refuses a referenced parameter.
		{"unbound parameter", "MATCH (a:Asset {id: $id}) RETURN a", false, []string{CodeUnboundParameter}},
		{"$ in a string is no parameter", "MATCH (a:Asset) WHERE a.name = '$id' RETURN a LIMIT 1", true, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Validate(tt.q)
			assert.Equal(t, tt.ok, r.OK)
			assert.Equal(t, tt.codes, codes(r.Errors), Summary(r.Errors))
		})
	}
	assert.Contains(t, Validate("MATCH (n) SET n.x = 1").Errors[0].Message, `keyword "SET"`)
}

func TestSummary(t *testing.T) {
	s := Summary(Lint("MATCH (a:Assett) RETURN a LIMIT 1"))
	assert.Equal(t, `line 1 col 10: node label "Assett" does not exist (did you mean Asset?)`, s)
	assert.Empty(t, Summary(nil))
}

func TestEditDistance(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		d    int
	}{{"", "", 0}, {"a", "", 1}, {"", "abc", 3}, {"kitten", "sitting", 3}, {"asset", "asset", 0}, {"assett", "asset", 1}, {"flaw", "lawn", 2}} {
		assert.Equal(t, tt.d, editDistance(tt.a, tt.b), tt.a+"/"+tt.b)
	}
}

// An empty result over a relationship declared for other endpoints too names
// the siblings, so a guessed RunsImage on an ECS service is right next call.
func TestEmptyResultHints(t *testing.T) {
	hints := EmptyResultHints("MATCH (w)-[:RunsImage]->(i:Asset) RETURN w LIMIT 5")
	require.Len(t, hints, 1)
	assert.Contains(t, hints[0], "RunsImage runs K8sWorkload→Asset")
	assert.Contains(t, hints[0], "RunsImageAsset (Asset→Asset)")

	hints = EmptyResultHints("MATCH (a:Asset)-[:DefinedInAsset]->(r:Repo) RETURN a LIMIT 5")
	require.Len(t, hints, 1)
	assert.Contains(t, hints[0], "DefinedInK8sWorkload (K8sWorkload→Repo)")
	assert.Contains(t, hints[0], "DefinedInIamRole (IamRole→Repo)")

	assert.Empty(t, EmptyResultHints("MATCH (w)-[:RunsImage|RunsImageAsset]->(i) RETURN w LIMIT 5"), "both already asked for")
	assert.Empty(t, EmptyResultHints("MATCH (r:IamRole)-[:CanAssume]->(b:IamRole) RETURN r LIMIT 5"), "no sibling")
	assert.Empty(t, EmptyResultHints("MATCH (a) RETURN a LIMIT 5"))
}

func TestSameFamily(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"RunsImage", "RunsImageAsset", true},
		{"ExecutesAs", "ExecutesAsK8sServiceAccount", true},
		{"DeploysTo", "DeploysToService", true},
		{"DefinedInAsset", "DefinedInIamRole", true},
		{"HoldsImage", "HoldsSecret", false},
		{"CanAssume", "CanEscalateTo", false},
		{"Accesses", "AccessesSecret", true},
	} {
		assert.Equal(t, tc.want, sameFamily(tc.a, tc.b), tc.a+"/"+tc.b)
	}
}

func TestSnakeCase(t *testing.T) {
	for in, want := range map[string]string{
		"Ec2Instance": "ec2_instance", "S3Bucket": "s3_bucket", "IAMRole": "iam_role",
		"LoadBalancer": "load_balancer", "K8sPod": "k8s_pod", "Role": "role", "asset": "asset",
	} {
		assert.Equal(t, want, snakeCase(in), in)
	}
}

func TestDidYouMean(t *testing.T) {
	assert.Equal(t, "did you mean CanAssume?", didYouMean("canasume", []string{"CanAssume", "HasRole"}, "fallback"))
	assert.Equal(t, "fallback", didYouMean("zzzzzzzz", []string{"CanAssume", "HasRole"}, "fallback"))
	assert.Equal(t, "fallback", didYouMean("x", nil, "fallback"))
}

func TestLex(t *testing.T) {
	toks, ok := lex("MATCH (a:`Group` {n: 'it''s'}) /* c */ RETURN a.x1 // tail")
	require.True(t, ok)
	var kinds []tokKind
	for _, tk := range toks {
		kinds = append(kinds, tk.kind)
	}
	assert.Equal(t, []tokKind{tokIdent, tokPunct, tokIdent, tokPunct, tokQuoted, tokPunct, tokIdent, tokPunct,
		tokString, tokString, tokPunct, tokPunct, tokIdent, tokIdent, tokPunct, tokIdent}, kinds)
	for _, bad := range []string{"MATCH (a) /* open", "MATCH (`a) RETURN a", "RETURN 'x"} {
		_, ok := lex(bad)
		assert.False(t, ok, bad)
	}
	line, col := lineCol("ab\ncd", 4)
	assert.Equal(t, [2]int{2, 2}, [2]int{line, col})
}
