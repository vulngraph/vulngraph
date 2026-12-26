package graphstore

import "strings"

// attackChainQueries are the multi-hop attacker-path entries of NamedQueries,
// with the internet-exposure and DSPM entries that close the catalogue.
var attackChainQueries = []NamedQuery{
	// ── Attack Chains ─────────────────────────────────────────────────────────
	// Multi-hop traversal queries that express full end-to-end attacker paths.
	// All use explicit MATCH chains, one MATCH per hop.

	{
		Name:   "full_blast_radius_3hop",
		GoWalk: true,
		Description: "3-hop blast radius from a seed of any label: every node within three hops of attacker movement. " +
			"The Query shows the outbound rels; the walk also follows " + strings.Join(blastWalkInboundRels, ", ") +
			" against their stored direction, which one path pattern cannot express.",
		Params: []string{"id"},
		// Go-orchestrated like "blast_radius" above (same blastRadiusGraph,
		// hops=3) — the Query string below is documentation only, not
		// executed. See "blast_radius"'s comment for why. Its rel list is the
		// walk's outbound set (relWalk), endpoints unlabelled because the walk
		// leaves every label: TestFullBlastRadiusDocMatchesTheWalk.
		Query: `
MATCH p = (seed {id: $id})-[:Accesses|AccessesK8sWorkload|AccessesSecret|AssignedTo|Binds|BindsK8sWorkload|CanAssume|CanEscalateTo|ConnectedViaSG|ContainsData|DeploysTo|DeploysToService|DnsPointsTo|ExecutesAs|ExecutesAsK8sServiceAccount|ExecutesAsK8sWorkload|FederatedAccess|FederatedAccessAsset|FederatedAccessK8sWorkload|GitHubAppInstallation|GitHubGrantRepository|GitHubInstallationGrant|GitHubTokenGrant|GitHubTokenRepository|GitHubWorkflow|GitHubWorkflowCall|GitHubWorkflowToken|GrantsAccessTo|GrantsAdmin|HasRole|HoldsSecret|KeyExposedIn|MemberOf|MemberOfGroup|ProtectedBy|RunsImage|RunsImageAsset*1..3]->(reached)
RETURN p
LIMIT 100`,
	},
	{
		Name:        "internet_to_high_risk_role_3hop",
		Description: "Attack chain: internet-exposed asset → the IAM role it executes as → a high-risk role (graph risk score >= 70) that role can assume." + graphRiskNote,
		Params:      []string{},
		// Three explicit MATCH hops: internet → exposed entry → its execution role → target.
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[r1:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[r2:CanAssume]->(target:IamRole)
WHERE target.score >= 70
RETURN entry, r1, role, r2, target
ORDER BY target.score DESC
LIMIT 25`,
	},
	{
		Name:        "supply_chain_risk",
		Description: "Repos that deploy to internet-exposed k8s workloads (supply chain compromise path)",
		Params:      []string{},
		// Repo → DeploysTo → K8sWorkload, exposed at any tier.
		// DeploysTo is Repo→K8sWorkload; no multi-hop variable-length path needed.
		// Returns the repo and the exposed workload for graph rendering.
		Query: `
MATCH (repo:Repo)-[d:DeploysTo]->(asset:K8sWorkload)
MATCH (asset)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
RETURN repo, d, asset
ORDER BY asset.score DESC
LIMIT 30`,
	},
	{
		Name:        "github_to_k8s_to_exposed",
		Description: "GitHub repos -> deploy -> k8s workload -> internet-exposed service (full CI/CD supply chain blast path)",
		Params:      []string{},
		// Three-hop path requiring native graph traversal: source repo -> what it deploys -> what exposes it.
		// Useful for: 'if this repo is compromised, what internet-facing services are affected?'
		// The svc-selector-match hop uses AccessesK8sWorkload (Asset->K8sWorkload),
		// not the generic Accesses (Asset->Asset), which would drop every
		// k8s_deployment/k8s_pod destination. app is typed :K8sWorkload directly
		// (DeploysTo's dst; the label already constrains type).
		Query: `
MATCH (repo:Repo)-[:DeploysTo]->(app:K8sWorkload)
MATCH (svc:Asset)-[:AccessesK8sWorkload]->(app)
MATCH (svc {exposed: 1})-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE svc.type = 'k8s_service'
RETURN repo, app, svc
ORDER BY svc.score DESC
LIMIT 30`,
	},
	{
		Name:        "high_blast_radius_exposed",
		Description: "Internet-exposed assets and the assets one hop downstream of them, highest-risk entries first." + graphRiskNote,
		Params:      []string{},
		// Enumerates explicit outbound rel types instead of untyped (entry)-[]->(reached)
		// so only the intended rels count as "downstream". InVPC, ConnectedViaSG,
		// AllowsFrom and AccessesK8sWorkload are deliberately excluded: InVPC's
		// destination types are all NeverSyncTypes so the table is always empty;
		// ConnectedViaSG is SG membership and AllowsFrom points against attacker
		// movement (see lateral_movement_via_sg for the security-group path).
		// reached is unlabelled: ExecutesAs and HasRole end at IamRole and
		// AccessesK8sWorkload at K8sWorkload, so `reached:Asset` would drop the
		// role an exposed workload runs as, the main thing it reaches.
		// ORDER BY uses the entry's score directly, not a per-entry blast count.
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[:ExecutesAs|HasRole|Accesses|AccessesK8sWorkload|DnsPointsTo|ProtectedBy|Binds]->(reached)
RETURN entry, reached
ORDER BY entry.score DESC
LIMIT 30`,
	},
	{
		Name:        "blast_radius_deep",
		Description: "Internet-exposed assets ranked by how many nodes they reach within 3 hops of attacker movement: each row's reach is the count for the asset id beside it. The wildcard secret and data classes are concepts, not nodes reached, and are not counted.",
		Params:      []string{},
		// The movement rels are the set the former blast_radius_count function
		// walked (Asset hops plus IamRole CanAssume/CanEscalateTo/AccessesSecret),
		// minus ExposedToInternet, whose only destination is the internet sentinel,
		// InVPC, which is never loaded, and AllowsFrom, which an attacker moves
		// against (a one-direction path cannot follow it).
		Query: `
MATCH (n:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (n)-[:ExecutesAs|HasRole|ConnectedViaSG|DnsPointsTo|ProtectedBy|RunsImage|Binds|Accesses|CanAssume|CanEscalateTo|AccessesSecret*1..3]->(m)
WHERE m.id <> 'secret:*' AND NOT m.id STARTS WITH 'dataclass:'
WITH n, count(DISTINCT m) AS reach
RETURN n, n.id AS id, reach
ORDER BY reach DESC, n.id
LIMIT 20`,
	},
	{
		Name:        "attack_path_check",
		Description: "Shortest attacker-movement path (up to 4 hops) from one node to another, by ID — empty when none exists",
		Params:      []string{"src_id", "dst_id"},
		Query: `
MATCH p = (src {id: $src_id})-[:ExposedToInternet|ExecutesAs|HasRole|ConnectedViaSG|DnsPointsTo|ProtectedBy|RunsImage|Binds|Accesses|CanAssume|CanEscalateTo|AccessesSecret* SHORTEST 1..4]->(dst {id: $dst_id})
RETURN p`,
	},
	{
		Name:        "internet_exposed_assets",
		Description: "Internet-exposed assets at every exposure tier (exposed = 1 on a returned asset is confirmed), highest risk first." + graphRiskNote,
		Params:      []string{},
		// exposed (INT32) — use = 1 not = true.
		Query: `
MATCH (n:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN n
ORDER BY n.score DESC
LIMIT 30`,
	},
	{
		Name:        "sensitive_data_exposed",
		Description: "DSPM toxic combination: internet-exposed or public data stores holding sensitive data (PII/PCI/health/financial/credentials)",
		Params:      []string{},
		Query: `
MATCH (a:Asset)-[r:ContainsData]->(dc:DataClass)
WHERE dc.id <> 'dataclass:internal' AND (a.exposed = 1 OR a.public = 1)
RETURN a, r, dc
ORDER BY a.score DESC
LIMIT 100`,
	},
	{
		Name:        "unencrypted_sensitive_data",
		Description: "DSPM: sensitive data stores with no encryption-at-rest — data exposure if the storage layer is compromised",
		Params:      []string{},
		Query: `
MATCH (a:Asset)-[r:ContainsData]->(dc:DataClass)
WHERE dc.id <> 'dataclass:internal' AND a.encrypted = 0
RETURN a, r, dc
ORDER BY a.score DESC
LIMIT 100`,
	},
	{
		Name:        "sensitive_data_reachable_by_escalating_role",
		Description: "DSPM data attack path: a role that can escalate to a high-risk role (graph risk score >= 60) also holds access to a secret store with sensitive data." + graphRiskNote,
		Params:      []string{},
		Query: `
MATCH (role:IamRole)-[a:AccessesSecret]->(store:Asset)
MATCH (store)-[c:ContainsData]->(dc:DataClass)
MATCH (role)-[e:CanEscalateTo]->(target:IamRole)
WHERE dc.id <> 'dataclass:internal' AND target.score >= 60
RETURN role, a, store, c, dc, e, target
ORDER BY target.score DESC
LIMIT 50`,
	},
}
