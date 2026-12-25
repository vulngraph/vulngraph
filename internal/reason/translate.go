package reason

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/internal/llm"
)

// GraphTranslator turns a natural-language question into a validated
// explore.GraphQuerySpec via the configured LLM. It implements explore.Translator. The spec
// is returned for the user to review/edit — it is never executed here.
type GraphTranslator struct {
	doer messageDoer
}

func NewGraphTranslator(client llm.Client) *GraphTranslator {
	return &GraphTranslator{doer: &llmDoer{client: client}}
}

// CypherTranslator turns a natural-language security question into a raw
// Cypher query. It implements explore.CypherTranslator. The generated
// Cypher is validated by graphquery.IsReadOnly before execution — the LLM
// output never reaches the graph engine unvalidated.
type CypherTranslator struct {
	doer messageDoer
}

func NewCypherTranslator(client llm.Client) *CypherTranslator {
	return &CypherTranslator{doer: &llmDoer{client: client}}
}

// cypherSystemPrompt is assembled at init: the node-label, property and
// relationship-table sections and the flag rule are generated from the
// graphschema registry, so the prompt can never advertise an unloaded rel, a
// label nothing loaded reaches, or a property the DDL lacks.
// TestCypherPromptRelsAreLoaded and TestPromptPropertiesExist pin the examples too.
var cypherSystemPrompt = cypherPromptHead + "SCHEMA — " + graphschema.NodeLabelBlock() + "\n" + cypherPromptSentinel +
	graphschema.RelSchemaBlock() + cypherPromptExamples + cypherPromptRules + "- " + graphschema.FlagRule() + "\n" + cypherPromptRulesTail

const cypherPromptHead = `You are a graph database expert. Convert the security analyst's natural-language question into a valid read-only Cypher query.

` + cypherPromptEnvelope

// cypherPromptEnvelope is the reply shape parseCypherReply reads. The examples
// below show only the CYPHER part.
const cypherPromptEnvelope = `REPLY FORMAT — exactly these sections, in this order, as plain text:
INTERPRETATION: one sentence saying what the query looks for, in the schema's terms (labels, relationships, filters)
NOT_APPLIED: <term> | <why the graph cannot express it>   (one line per part of the question the query does NOT apply; omit the line when the query applies all of it)
CYPHER:
<the query>

Never drop a condition silently: a word in the question that narrows the answer (admin, production, a name, a date, a count) is either applied in the query or listed under NOT_APPLIED. Never approximate a condition with a different one (for example, a risk score is not admin).

Example reply (to "which IAM roles created last week can escalate to another role"):
INTERPRETATION: IAM roles with a CanEscalateTo privilege-escalation path to another IAM role, riskiest target first
NOT_APPLIED: created last week | no IamRole property records when a role was created, so roles of every age are shown
CYPHER:
MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole)
RETURN r, e, t
ORDER BY t.score DESC LIMIT 50

`

const cypherPromptSentinel = `Special sentinel: Asset {id: 'internet'} — the target of confirmed and possible exposure edges. "Exposed", "internet-exposed", "internet-facing", "public-facing" and "reachable from the internet" mean EVERY exposure tier: match the ExposedToInternet (or ExposedToInternetK8sWorkload) edge to the sentinel and do NOT require exposed: 1. exposed = 1 is the confirmed tier only; many load balancers, ECS services and API gateways are possible-tier (their listeners, security groups or routes are gated or unread), so requiring it drops them. Require exposed: 1 on the source node only when the question asks for confirmed exposure. A positive internet_hops value is a weighted reach distance and can also represent possible public access.
No edge runs from a security group to the internet: a rule open to 0.0.0.0/0 or ::/0 shows as the ExposedToInternet edge of the asset it admits, whose via names the open rule: ` + worldOpenVias + `.

`

// worldOpenVias is graphschema.WorldOpenViaList() written out, because the
// regression corpus reads the prompt's constants as literals;
// TestCypherPromptWorldOpenViasMatchSchema pins the copy.
const worldOpenVias = `['aws_sg_world_open', 'azure_nsg_world_open', 'gcp_firewall_open', 'aws_lb_listener_world_open']`

const cypherPromptExamples = `
EXAMPLES:
Q: show all internet-exposed assets with high risk
A: MATCH (a:Asset)-[r:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE a.score >= 61
RETURN a, r
ORDER BY a.score DESC LIMIT 50

Q: assets with confirmed direct internet exposure
A: MATCH (a:Asset {exposed: 1})-[r:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN a, r
ORDER BY a.score DESC LIMIT 50

Q: security groups open to 0.0.0.0/0
A: MATCH (a:Asset)-[e:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE e.via IN ` + worldOpenVias + `
MATCH (a)-[c:ConnectedViaSG]->(sg:Asset {type: 'security_group'})
RETURN a, e, c, sg
ORDER BY a.score DESC LIMIT 50

Q: which IAM roles can escalate to another role
A: MATCH (a:IamRole)-[r:CanEscalateTo]->(b:IamRole)
RETURN a, r, b
ORDER BY b.score DESC LIMIT 50

Q: which IAM roles can escalate to admin
A: MATCH (a:IamRole)-[r:CanEscalateTo|CanAssume]->(t:IamRole)
WHERE t.admin_known = 1 AND t.is_admin = 1
  AND NOT (a.admin_known = 1 AND a.is_admin = 1)
RETURN a, r, t
ORDER BY a.score DESC LIMIT 50

Q: which github repos can assume AWS roles via OIDC
A: MATCH (repo:Repo)-[f:FederatedAccess]->(role:IamRole)
RETURN repo, f, role
ORDER BY role.score DESC LIMIT 50

Q: blast radius — what can an asset reach in 2 hops
A: MATCH (seed:Asset {id: 'REPLACE_ID'})-[r1:ExecutesAs|HasRole|Accesses|DnsPointsTo|ProtectedBy|Binds]->(hop1:Asset)
MATCH (hop1)-[r2:ExecutesAs|HasRole|Accesses|DnsPointsTo|ProtectedBy|Binds]->(hop2:Asset)
RETURN seed, r1, hop1, r2, hop2 LIMIT 100

Q: workloads that can assume high-risk IAM roles
A: MATCH (a:Asset)-[r1:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[r2:CanAssume]->(target:IamRole)
WHERE target.score >= 70
RETURN a, r1, role, r2, target
ORDER BY target.score DESC LIMIT 30

Q: databases reachable from internet-exposed assets through security groups
A: MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[:ConnectedViaSG]->(src:Asset)
MATCH (dst:Asset)-[a:AllowsFrom]->(src)
MATCH (db:Asset)-[:ConnectedViaSG]->(dst)
WHERE db.id <> entry.id
  AND db.type IN ['rds_instance','elasticache_cluster','redshift_cluster']
RETURN entry, src, a, dst, db
ORDER BY db.score DESC LIMIT 50

Q: certificates expiring in the next 30 days
A: MATCH (a:Asset)
WHERE a.type IN ['k8s_certificate','acm_certificate','gcp_ssl_certificate'] AND a.expiring_soon = 1
RETURN a
ORDER BY a.days_until_expiry ASC LIMIT 100

Q: public-facing services deployed from github repos
A: MATCH (r:Repo)-[d:DeploysToService]->(a:Asset)
MATCH (a)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN r, d, a
ORDER BY a.score DESC LIMIT 50

Q: GitHub repos with OIDC access that can assume high-risk roles (risk score >= 60)
A: MATCH (repo:Repo)-[:FederatedAccess]->(role:IamRole)
MATCH (role)-[:CanAssume]->(target:IamRole)
WHERE target.score >= 60
RETURN repo, role, target
ORDER BY target.score DESC LIMIT 30

Q: kubernetes services exposed to the internet
A: MATCH (s:Asset)-[r:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE s.type = 'k8s_service'
RETURN s, r
ORDER BY s.score DESC LIMIT 50

Q: show top risky assets with KEV findings
A: MATCH (n:Asset)
WHERE n.has_kev = 1
RETURN n
ORDER BY n.score DESC LIMIT 50

Q: how many repositories deploy to public-facing assets?
A: MATCH (r:Repo)-[:DeploysToService]->(a:Asset)
MATCH (a)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN count(DISTINCT r) AS repo_count

Q: count internet-exposed assets by provider
A: MATCH (a:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN a.provider AS provider, count(*) AS n
ORDER BY n DESC LIMIT 50

Q: internet-exposed stores holding sensitive data (DSPM toxic combination)
A: MATCH (a:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (a)-[c:ContainsData]->(dc:DataClass)
WHERE dc.id <> 'dataclass:internal'
RETURN a, c, dc
ORDER BY a.score DESC LIMIT 50

Q: which SSO groups grant admin, and to which AWS accounts
A: MATCH (g:` + "`Group`" + `)-[:AssignedTo]->(ps:PermissionSet)
MATCH (ps)-[:GrantsAdmin]->(a:CloudAccount)
RETURN g.name AS grp, ps.name AS permission_set, collect(a.name) AS accounts
ORDER BY grp

`

const cypherPromptRules = `
RULES:
- Reply in the REPLY FORMAT above — no other explanation, no markdown fences
- Admin: an AWS IAM role or user is admin where admin_known = 1 AND is_admin = 1; never write is_admin alone (admin_known = 0 is unknown, not "not admin") and never approximate admin with a risk score. admin_unless_scp = 1 (only beside admin_known = 0) is a role or user whose own policies grant admin while its SCPs were not read: admin unconfirmed, NEVER admin. Never count it as admin; only a question about unconfirmed or possible admins filters on it, and the INTERPRETATION then says unconfirmed. An Identity Center permission set is admin where grants_admin = 1 on PermissionSet, or by the GrantsAdmin edge. Admin of a GCP or Azure identity is not recorded: list it under NOT_APPLIED
- For "how many"/"count"/"total"/"average" questions, use an aggregate (count/sum/avg/min/max) with an AS alias and RETURN the scalar — do NOT return whole nodes. Aggregate results come back as a table, not a graph. An aggregate RETURN needs no LIMIT
- To break a count down by a dimension, RETURN the grouping key plus the aggregate (e.g. RETURN a.provider AS provider, count(*) AS n)
- Always add LIMIT (max 200) for queries that RETURN nodes/edges
- Use ORDER BY score DESC unless another sort is more meaningful
- score is 0–100 (higher = more risk)
`

const cypherPromptRulesTail = `- Variable-length paths need an explicit upper bound of at most 6, e.g. (a:IamRole)-[:CanAssume*1..3]->(b:IamRole). The engine caps path depth at 6: a larger upper bound is rejected, and a bare [*] stops at 6 hops
- Prefer explicit rel types, e.g. -[:CanAssume|CanEscalateTo]->, over untyped (n)-[]->(m) patterns — typed traversal is cheaper and states the question's intent
- ExposedToInternet rel is Asset→Asset only — EC2 instances and security groups are :Asset nodes (filter by type); for a k8s workload source use ExposedToInternetK8sWorkload
- The Group node label is a RESERVED keyword — ALWAYS write it backtick-escaped: (g:` + "`Group`" + `), never bare (g:Group), which fails to parse. Never use "group" as a RETURN alias or ORDER BY key either — alias it (e.g. AS grp)
- Package is NOT queryable here: package inventory is served on demand, and a query naming Package, RunsPackage or DependsOn is rejected
- ProtectedBy direction is (instance|load_balancer)-[:ProtectedBy]->(security_group/NSG) — the protected resource is the source node
- Never use CREATE, MERGE, SET, DELETE, DROP, COPY, ALTER, CALL, or any write operation`

// TranslateToCypher converts a natural-language security question to Cypher,
// with the model's own reading of the question and the parts it could not apply.
func (t *CypherTranslator) TranslateToCypher(ctx context.Context, nl string) (explore.CypherTranslation, error) {
	if strings.TrimSpace(nl) == "" {
		return explore.CypherTranslation{}, fmt.Errorf("TranslateToCypher: empty question")
	}
	reply, err := t.doer.do(ctx, cypherSystemPrompt, nl)
	if err != nil {
		return explore.CypherTranslation{}, fmt.Errorf("TranslateToCypher: %w", err)
	}
	return parseCypherReply(reply), nil
}

// parseCypherReply reads the REPLY FORMAT envelope. A reply without the CYPHER:
// marker is taken as a bare query (what the model returns when it follows the
// examples rather than the format), with no interpretation: an absent
// interpretation is unknown, and the UI then shows only what the query itself
// says. The query is validated by the caller, never here.
func parseCypherReply(reply string) explore.CypherTranslation {
	reply = stripFences(strings.TrimSpace(reply))
	head, query, found := cutLine(reply, "CYPHER:")
	if !found {
		return explore.CypherTranslation{Cypher: reply}
	}
	tr := explore.CypherTranslation{Cypher: stripFences(strings.TrimSpace(query))}
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "INTERPRETATION:"); ok {
			tr.Interpretation = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "NOT_APPLIED:"); ok {
			term, reason, _ := strings.Cut(v, "|")
			if term = strings.TrimSpace(term); term != "" {
				tr.NotApplied = append(tr.NotApplied, explore.UnappliedTerm{Term: term, Reason: strings.TrimSpace(reason)})
			}
		}
	}
	return tr
}

// cutLine splits s at the first line that starts with marker; the text after
// the marker on that line belongs to the second half.
func cutLine(s, marker string) (before, after string, found bool) {
	if strings.HasPrefix(s, marker) {
		return "", s[len(marker):], true
	}
	if i := strings.Index(s, "\n"+marker); i >= 0 {
		return s[:i], s[i+1+len(marker):], true
	}
	return s, "", false
}

// stripFences drops markdown code-fence lines the model adds despite the rules.
func stripFences(s string) string {
	if !strings.Contains(s, "```") {
		return s
	}
	var inner []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			continue
		}
		inner = append(inner, l)
	}
	return strings.TrimSpace(strings.Join(inner, "\n"))
}

// graphSystemPrompt advertises exactly the rel tables the structured expand
// path can traverse (the registry's Expand set) — a rel outside that set
// would silently return nothing on both the graph engine path and the ClickHouse
// fallback.
var graphSystemPrompt = `You translate a security analyst's question about a cloud asset graph into a JSON GraphQuerySpec. Respond with ONLY the JSON object:
{"seed":{"ids":[],"types":[],"provider":""},"traverse":[{"edge_types":[],"direction":"out|in|both","max_hops":1}],"max_nodes":500,"max_edges":2000}
- seed selects starting assets: by explicit "ids", or by "types" (e.g. ec2_instance, security_group, gce_instance, github_repo, vpc_network) and/or "provider" (aws|gcp|github). At least one of ids/types/provider is required, except for the empty seed below.
- traverse is ordered hops; edge_types must use exact PascalCase rel table names: ` + expandRelNames() + `. Omit edge_types to follow any of these edges.
- Keep max_hops small (1-3). Omit fields you don't need.
- direction "both" always names edge_types: a two-way walk over every edge type crosses shared nodes (the internet node, a VPC) into unrelated assets.
- ` + specCannotFilter + `
- ` + specRelationship + `
- ` + specBlastRadius + `
Examples:
  "which security groups protect my EC2 instances?" → {"seed":{"types":["ec2_instance"],"provider":"aws"},"traverse":[{"edge_types":["ProtectedBy"],"direction":"out","max_hops":1}],"max_nodes":500,"max_edges":2000}
  "what can this role access?" → {"seed":{"ids":["<role-id>"],"types":[]},"traverse":[{"edge_types":["Accesses"],"direction":"out","max_hops":2}],"max_nodes":500,"max_edges":2000}
  "what runs inside this VPC?" → {"seed":{"types":["vpc_network"],"provider":"gcp"},"traverse":[{"edge_types":["Accesses"],"direction":"in","max_hops":1}],"max_nodes":500,"max_edges":2000}
  "which assets execute as this role?" → {"seed":{"ids":["<role-id>"],"types":[]},"traverse":[{"edge_types":["ExecutesAs","HasRole"],"direction":"in","max_hops":1}],"max_nodes":500,"max_edges":2000}`

// specCannotFilter keeps a property question off the spec path: a spec
// returns every seed it matched, so "which EC2 instances are exposed" as a
// type seed answers "which EC2 instances exist". An empty seed is ErrNoSeed,
// which sends the question to the Cypher translator, where the filter can be
// written.
const specCannotFilter = `A spec cannot filter assets by a property or condition: every seed it matches is returned, whether or not a traversal reaches anything from it. ` +
	`If the question restricts assets by a property or condition (internet exposure, public, risk score, KEV or exploitability, encryption, age, a count), respond with {"seed":{}} so it is answered another way.`

// specRelationship keeps a relationship question off the spec path: seeded by
// type, a spec returns every asset of the type and the few edges among them,
// so "which roles can escalate" listed every role.
const specRelationship = `If the question asks which assets of a type take part in a relationship (which roles can escalate to another role, which repos can assume a role), respond with {"seed":{}}: a type seed returns every asset of the type, not only those in the relationship.`

// specBlastRadius sends a blast-radius question to the blast walk: graph_query
// answers a one-id spec for it with the same walk get_asset_context runs
// (attack direction, the walked edge set, the seed's depth), which a spec's
// traversal cannot express.
const specBlastRadius = `For a blast-radius question about one asset ("what is the blast radius of X", "what can X reach if compromised"), respond with that asset's id as the only seed and no traverse: {"seed":{"ids":["<id>"]}}.`

// expandRelNames renders the structured-expand rel set for graphSystemPrompt.
func expandRelNames() string {
	var names []string
	for _, r := range graphschema.ExpandRels() {
		names = append(names, r.Name)
	}
	return strings.Join(names, ", ")
}

func (t *GraphTranslator) Translate(ctx context.Context, nl string) (explore.GraphQuerySpec, error) {
	if strings.TrimSpace(nl) == "" {
		return explore.GraphQuerySpec{}, fmt.Errorf("Translate: empty query")
	}
	text, err := t.doer.do(ctx, graphSystemPrompt, nl)
	if err != nil {
		return explore.GraphQuerySpec{}, fmt.Errorf("Translate: %w", err)
	}
	return parseSpec(text)
}

// parseSpec extracts and validates the spec JSON from the model's reply,
// using decodeJSONReply (reason.go) — the same parser used by
// parsePlan/parseVerdict, since GraphTranslator is exposed to the same
// stray-prose-around-JSON failure mode as those callers. parseSpec goes
// through do() (schema=nil), so it deliberately does not gain adaptive
// thinking or the larger token budget — those stay scoped to doJSON's
// callers.
func parseSpec(text string) (explore.GraphQuerySpec, error) {
	var spec explore.GraphQuerySpec
	if err := decodeJSONReply(text, &spec); err != nil {
		return explore.GraphQuerySpec{}, fmt.Errorf("parseSpec: %w", err)
	}
	if len(spec.Seed.IDs) == 0 && len(spec.Seed.Types) == 0 && spec.Seed.Provider == "" {
		return explore.GraphQuerySpec{}, fmt.Errorf("parseSpec: %w", explore.ErrNoSeed)
	}
	return spec, nil
}
