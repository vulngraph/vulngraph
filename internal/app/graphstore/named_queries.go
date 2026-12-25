package graphstore

// NamedQuery describes a read-only investigation served by RunNamedQuery.
// Inventory entries use bounded inventory traversal; their Query text documents
// the relationship pattern, and is not executable as raw Cypher.
// These showcase patterns a native graph engine makes possible: enriched risk
// scores, multi-hop IAM escalation chains, and cross-domain exposure correlation.
type NamedQuery struct {
	Inventory bool `json:"-"`
	// GoWalk marks an entry RunNamedQuery answers with a Go walk
	// (runBlastRadiusNamedQuery): its Query documents the shape and is not
	// what runs, so as raw Cypher it would answer differently.
	GoWalk      bool `json:"-"`
	Name        string
	Description string
	Query       string
	// Params lists $variable names the caller must bind (empty = no params).
	Params []string
}

// graphRiskNote ends every description that names a score threshold or
// ranking: a reader otherwise takes score for the worst finding's score.
const graphRiskNote = " Score is the graph risk score, propagated over the graph, not the worst finding's score (max_score)."

// NamedQueries is the catalog served by GET /api/graph/queries.
// Each entry is a read-only Cypher query validated by graphquery.IsReadOnly.
//
// Conventions every entry follows:
//   - Boolean signal fields (exposed, has_kev, exploitable, toxic_combo) are INT32;
//     compare with = 1, not = true. `exposed` is the CONFIRMED-tier flag; possible
//     public access also produces an ExposedToInternet edge, with the node at
//     internet_hops = 1. A query about internet-facing assets matches the edge
//     (every tier) and leaves the tier on the returned node (exposed = 1 means
//     confirmed): load balancers, ECS services and API gateways are possible-tier
//     until a path evaluator proves them, so requiring exposed = 1 would return
//     nothing for them. Only a query that asserts observed exposure filters on it.
//     The exceptions keep exposed = 1 on purpose: the k8s Service queries
//     (k8s_internet_exposed_services, k8s_exposed_service_to_workload,
//     github_to_k8s_to_exposed), because a public LoadBalancer Service is graded
//     confirmed unless a source range limits it, so confirmed is the common case
//     there; and sensitive_data_exposed, whose `a.public = 1` arm already admits
//     possible-tier public data stores. The three package inventory queries
//     (supply_chain_exposure, high_risk_package_dependents,
//     kev_packages_on_exposed_assets) are Go-orchestrated, not run from this
//     text, and deliberately list confirmed direct exposure only
//     (TestNamedPackageExposureUsesDirectEvidence). K8s workload queries match
//     the ExposedToInternetK8sWorkload edge at every tier.
//   - Labels that are Cypher reserved words (Group) must be backtick-quoted.
//   - RETURN node/relationship objects — named queries render as a graph. A
//     scalar a description promises (blast_radius_deep's reach count, a
//     certificate's expired flag) is returned beside its node with that node's
//     id (n.id AS id, …), so each row names the node it describes; RunNamedQuery
//     carries those rows with the graph.
//   - score is the graph risk score: the asset's own risk propagated over the
//     graph by BFS, not its worst finding's score (max_score). A description
//     that names a score threshold or ranking says so (graphRiskNote).
//   - Enumerate explicit rel types rather than an untyped -[]->: the rel list is
//     what decides which relationships a query follows.
//   - Package traversals (RunsPackage, DependsOn) are not loaded into the graph engine:
//     those entries are Inventory, served from ClickHouse, and their Query only
//     documents the pattern. Which rels are loaded, and their FROM/TO labels,
//     is the graphschema registry; TestCypherLintCorpusIsClean lints every
//     executable entry against it.
//   - ProtectedBy is Asset→Asset, written by collectors from the protected resource to its
//     security group: (instance|load_balancer)-[:ProtectedBy]->(security_group).
//   - A workload's IAM role is ExecutesAs OR HasRole (an EC2 instance profile):
//     a workload→role hop matches both, or every EC2 instance drops out.
//   - Sharing a security group is not a network path: AWS admits a member's
//     traffic only through an ingress rule naming its SG (or a CIDR covering it).
//     ConnectedViaSG is membership; the allow is (permitting)-[:AllowsFrom]->(admitted),
//     a self-loop when an SG admits its own members. An attacker moves AGAINST
//     AllowsFrom, so an outbound AllowsFrom hop is never attacker movement.
var NamedQueries = append([]NamedQuery{
	{
		Name:        "internet_exposed_high_risk",
		Description: "Internet-exposed assets with a graph risk score in the high band or above (>= 61), at every exposure tier: exposed = 1 on a returned asset is confirmed, otherwise it is possible." + graphRiskNote,
		Params:      []string{},
		Query: `
MATCH (a:Asset)-[e:ExposedToInternet]->(net:Asset {id: 'internet'})
WHERE a.score >= 61
RETURN a, e, net
ORDER BY a.score DESC
LIMIT 50`,
	},
	{
		Name:        "attack_path_internet_to_iam",
		Description: "Full attack path: internet entry (any exposure tier; exposed = 1 is confirmed) -> workload -> IAM role -> assumed target role",
		Params:      []string{},
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[:CanAssume]->(target:IamRole)
WHERE entry.score >= 40
RETURN entry, role, target
ORDER BY entry.score DESC
LIMIT 25`,
	},
	{
		Name:        "blast_radius",
		Description: "Direct neighbours of a seed asset (one hop outbound)",
		Params:      []string{"id"},
		GoWalk:      true,
		// This is Go-orchestrated (RunNamedQuery dispatches to blastRadiusGraph in
		// repo_cypher.go), not executed as raw Cypher — a raw MATCH here only ever
		// seeds the generic Asset label, so a seed of any other the graph engine node type
		// would silently return empty. blastRadiusGraph seeds and traverses across
		// all 6 the graph engine node labels safely. The Query field below documents the
		// approximated shape (single-hop outbound from seed); it is not executed.
		Query: `
MATCH (seed:Asset {id: $id})-[r]->(reached)
RETURN seed, r, reached
ORDER BY reached.score DESC
LIMIT 100`,
	},
	{
		Name:        "lateral_movement_via_sg",
		Description: "Internet-exposed assets and the assets they can reach because a security group on the target admits the entry's security group (self-references included). Only security-group-referencing rules are modelled: a CIDR rule covering the entry's private address is not, and sharing a security group alone is not a path.",
		Params:      []string{},
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[:ConnectedViaSG]->(src:Asset)
MATCH (dst:Asset)-[a:AllowsFrom]->(src)
MATCH (pivot:Asset)-[:ConnectedViaSG]->(dst)
WHERE pivot.id <> entry.id
RETURN entry, src, a, dst, pivot
ORDER BY pivot.score DESC
LIMIT 50`,
	},
	// ── Deep CIEM — CanEscalateTo edges from the CIEM technique catalogue ───
	// CanEscalateTo differs from CanAssume: these are permission-based attacks
	// (CreatePolicyVersion, PassRole+Lambda, SSM SendCommand, etc.) not trust-policy
	// chaining. Both types are queryable — use CanEscalateTo|CanAssume to see all paths.
	{
		Name:        "ciem_escalation_paths",
		Description: "All CIEM technique-based privilege escalation paths (CanEscalateTo edges from the AWS, GCP and Azure technique catalogue)",
		Params:      []string{},
		Query: `
MATCH (a:IamRole)-[r:CanEscalateTo]->(b:IamRole)
RETURN a, r, b
ORDER BY b.score DESC
LIMIT 50`,
	},
	{
		Name:        "ciem_full_attack_chain",
		Description: "Full CIEM attack chain: internet-exposed workload → IAM role → CIEM or trust-policy escalation → high-risk role (graph risk score >= 70). Risk score ranks findings and reachability, not the permissions a role holds." + graphRiskNote,
		Params:      []string{},
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[r1:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[r2:CanEscalateTo|CanAssume]->(target:IamRole)
WHERE target.score >= 70
RETURN entry, r1, role, r2, target
ORDER BY target.score DESC
LIMIT 25`,
	},
	{
		Name:        "ciem_vs_trust_comparison",
		Description: "Roles with CIEM escalation paths that are NOT in CanAssume chains — attacks that bypass trust-policy detection entirely",
		Params:      []string{},
		Query: `
MATCH (a:IamRole)-[:CanEscalateTo]->(b:IamRole)
WHERE NOT (a)-[:CanAssume]->(b)
RETURN a, b
ORDER BY b.score DESC
LIMIT 50`,
	},
	{
		Name: "roles_escalating_to_admin",
		Description: "Identities not known to be admin themselves that reach an AWS admin principal (admin_known = 1 AND is_admin = 1) in one or two CIEM escalation or trust-policy steps, one path per identity, riskiest first. " +
			"A principal whose admin signal is unknown (admin_known = 0) is never a target, so while any remain the list is a lower bound." + graphRiskNote,
		Params: []string{},
		Query: `
MATCH p = (a:IamRole)-[:CanEscalateTo|CanAssume*1..2]->(t:IamRole)
WHERE t.admin_known = 1 AND t.is_admin = 1
  AND NOT (a.admin_known = 1 AND a.is_admin = 1)
WITH a, list_extract(collect(p), 1) AS p
ORDER BY a.score DESC
LIMIT 50
RETURN p`,
	},
	{
		Name:        "iam_privilege_escalation",
		Description: "Workloads whose IAM role can assume a high-risk target role (graph risk score >= 70, 2-hop)." + graphRiskNote,
		Params:      []string{},
		Query: `
MATCH (workload:Asset)-[:ExecutesAs|HasRole]->(start:IamRole)
MATCH (start)-[:CanAssume]->(target:IamRole)
WHERE target.score >= 70
RETURN workload, start, target
ORDER BY workload.score DESC
LIMIT 30`,
	},
	{
		Name:        "supply_chain_exposure",
		Inventory:   true,
		Description: "Internet-exposed assets running vulnerable packages (SBOM supply chain risk)",
		Params:      []string{},
		// RunsIn rel table (Package->Asset) is never populated —
		// the runs_in edge_type is remapped to Accesses (topology: pod->namespace, EC2->subnet).
		// RunsPackage (Asset->Package) is the populated direction for SBOM edges.
		// Traverse Asset->Package via RunsPackage and filter on exposed assets.
		Query: `
MATCH (app:Asset)-[rp:RunsPackage]->(pkg:Package)
MATCH (app {exposed: 1})-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE app.score >= 40
RETURN app, rp, pkg
ORDER BY app.score DESC
LIMIT 50`,
	},
	{
		Name:        "dns_chain_exposure",
		Description: "DNS records that resolve to internet-exposed targets",
		Params:      []string{},
		Query: `
MATCH (record:Asset)-[d:DnsPointsTo]->(target:Asset)
MATCH (target)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN record, d, target
ORDER BY target.score DESC
LIMIT 40`,
	},
	{
		Name:        "repos_deploying_to_exposed",
		Description: "Source repos that deploy to internet-exposed high-risk assets",
		Params:      []string{},
		Query: `
MATCH (repo:Repo)-[d:DeploysTo]->(app:K8sWorkload)
MATCH (app)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
WHERE app.score >= 61
RETURN repo, d, app
ORDER BY app.score DESC
LIMIT 30`,
	},
	{
		Name:        "top_composite_risk",
		Description: "Top 25 assets by graph risk score." + graphRiskNote,
		Params:      []string{},
		// Sorts directly on the score property rather than a computed composite.
		Query: `
MATCH (a:Asset)
WHERE a.score > 0
RETURN a
ORDER BY a.score DESC
LIMIT 25`,
	},
	{
		Name:        "github_oidc_to_aws_roles",
		Description: "GitHub repos that can assume IAM roles via OIDC — CI/CD cloud access",
		Params:      []string{},
		Query: `
MATCH (repo:Repo)-[f:FederatedAccess]->(role:IamRole)
RETURN repo, f, role
ORDER BY role.score DESC
LIMIT 50`,
	},
	{
		Name:        "github_oidc_full_chain",
		Description: "GitHub repos -> OIDC role -> assumed target role (2-hop CI/CD privilege escalation)",
		Params:      []string{},
		Query: `
MATCH (repo:Repo)-[f:FederatedAccess]->(entry:IamRole)
MATCH (entry)-[:CanAssume]->(target:IamRole)
WHERE entry.score >= 40
RETURN repo, f, entry, target
ORDER BY entry.score DESC
LIMIT 30`,
	},
	{
		Name:        "github_oidc_to_internet_exposed",
		Description: "GitHub repos with OIDC access to roles on internet-exposed workloads",
		Params:      []string{},
		Query: `
MATCH (repo:Repo)-[f:FederatedAccess]->(role:IamRole)
MATCH (role)<-[x:ExecutesAs|HasRole]-(workload:Asset)
MATCH (workload)-[:ExposedToInternet]->(:Asset {id: 'internet'})
RETURN repo, f, role, x, workload
ORDER BY workload.score DESC
LIMIT 30`,
	},
	{
		Name:        "repo_package_dependencies",
		Inventory:   true,
		Description: "Repos and the packages they depend on (SBOM — DependsOn edges)",
		Params:      []string{},
		Query: `
MATCH (repo:Repo)-[d:DependsOn]->(pkg:Package)
RETURN repo, d, pkg
ORDER BY repo.name
LIMIT 50`,
	},
	// ── "Where is package X used?" ───────────────────────────────────────────
	//
	// A Package node has no outbound loaded edge — every edge that answers "where
	// is this used" points AT it — so it can't be reached via blast_radius from a
	// seed. These two queries take a package name directly.
	//
	// Both queries key on p.name (the ecosystem-qualified package name, e.g.
	// "@acme-corp/db-client"), not p.id, so one name covers every version.
	{
		Name:        "package_source_repos",
		Inventory:   true,
		Description: "Which repos pull in a package, by package name — the SBOM half of \"where is this package used\"",
		Params:      []string{"name"},
		Query: `
MATCH (repo:Repo)-[d:DependsOn]->(pkg:Package)
WHERE pkg.name = $name
RETURN repo, d, pkg
ORDER BY repo.name
LIMIT 100`,
	},
	{
		Name:        "package_running_workloads",
		Inventory:   true,
		Description: "Which live workloads (k8s pods, ECS services, Cloud Run services) run a package, by package name — the runtime half of \"where is this package used\" (workload -> image -> package)",
		Params:      []string{"name"},
		// Two explicit hops: workload -> image -> package. RunsImage is a loaded rel
		// precisely so this second hop exists: without it the chain stops at the
		// container_image and no query can name the pod.
		// RunsImageAsset is the same hop from an ECS / Cloud Run service; the
		// unlabelled w matches either source label.
		Query: `
MATCH (img:Asset)-[rp:RunsPackage]->(pkg:Package)
WHERE pkg.name = $name
MATCH (w)-[ri:RunsImage|RunsImageAsset]->(img)
RETURN w, ri, img, rp, pkg
ORDER BY w.score DESC
LIMIT 100`,
	},
	{
		Name:        "high_risk_package_dependents",
		Inventory:   true,
		Description: "Repos depending on packages that run on exposed high-risk assets",
		Params:      []string{},
		// RunsIn (Package->Asset) is never populated. Use RunsPackage (Asset->Package)
		// to find assets running a given package, then join to the repo via DependsOn.
		Query: `
MATCH (repo:Repo)-[:DependsOn]->(pkg:Package)
MATCH (app:Asset)-[:RunsPackage]->(pkg)
WHERE app.score >= 61 AND app.exposed = 1
RETURN repo, pkg, app
ORDER BY app.score DESC
LIMIT 30`,
	},

	// --- Cross-account / cross-provider attack paths ---

	{
		Name:        "cross_account_role_chains",
		Description: "IAM roles that can assume roles in different AWS accounts — lateral movement across account boundaries",
		Params:      []string{},
		Query: `
MATCH (a:IamRole)-[r:CanAssume]->(b:IamRole)
WHERE a.account_id <> b.account_id AND b.account_id <> ''
RETURN a, r, b
ORDER BY b.score DESC
LIMIT 50`,
	},
	{
		Name:        "workloads_with_kev_packages",
		Inventory:   true,
		Description: "Cloud assets running packages with known-exploited (KEV) vulnerabilities",
		Params:      []string{},
		// RunsIn (Package->Asset) is never populated. Use RunsPackage (Asset->Package)
		// to find assets that run a KEV-affected package.
		// Package.has_kev (INT32) is populated by SignalsByResource.
		Query: `
MATCH (app:Asset)-[r:RunsPackage]->(pkg:Package)
WHERE pkg.has_kev = 1
RETURN app, r, pkg
ORDER BY app.score DESC
LIMIT 50`,
	},
	{
		Name:        "shared_iam_identity",
		Description: "IAM roles executed by multiple workloads — compromising one workload compromises all",
		Params:      []string{},
		// A pairwise self-join (w1,w2 both -[:ExecutesAs|HasRole]->role, pair-enumerated
		// before LIMIT) exhausts the graph engine's buffer pool once a role has hundreds of
		// executors. Aggregate the executor list per role instead (linear cost),
		// filter/sort/limit on the aggregate, then unwind — no pairwise blowup.
		Query: `
MATCH (role:IamRole)<-[:ExecutesAs|HasRole]-(w:Asset)
WITH role, collect(w) AS workloads
WHERE size(workloads) > 1
WITH role, workloads
ORDER BY role.score DESC
LIMIT 30
UNWIND workloads AS w
RETURN role, w`,
	},

	// --- K8s attack paths ---

	{
		Name:        "k8s_internet_exposed_services",
		Description: "Kubernetes LoadBalancer/NodePort services directly reachable from the internet",
		Params:      []string{},
		Query: `
MATCH (svc:Asset {exposed: 1})-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE svc.type = 'k8s_service'
RETURN svc
ORDER BY svc.score DESC
LIMIT 50`,
	},
	{
		Name:        "k8s_service_to_workload",
		Description: "K8s services and the deployments/pods they target (selector match via AccessesK8sWorkload edge)",
		Params:      []string{},
		// k8s_deployment/k8s_pod live under the dedicated K8sWorkload label, not
		// Asset — the generic Accesses table is Asset->Asset and would silently
		// drop these. `workload` is typed :K8sWorkload directly (the label already
		// constrains the type, so no separate WHERE type filter is needed).
		Query: `
MATCH (svc:Asset)-[r:AccessesK8sWorkload]->(workload:K8sWorkload)
WHERE svc.type = 'k8s_service'
RETURN svc, r, workload
ORDER BY svc.score DESC
LIMIT 50`,
	},
	{
		Name:        "k8s_exposed_service_to_workload",
		Description: "Internet-exposed k8s services and the workloads they front — direct attack surface",
		Params:      []string{},
		// Same label/edge shape as "k8s_service_to_workload" above.
		Query: `
MATCH (svc:Asset {exposed: 1})-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (svc)-[r:AccessesK8sWorkload]->(workload:K8sWorkload)
WHERE svc.type = 'k8s_service'
RETURN svc, r, workload
ORDER BY svc.score DESC
LIMIT 50`,
	},

	// --- High-value targets ---

	{
		Name:        "high_risk_roles",
		Description: "IAM roles with graph risk score >= 81, the page band. Risk score ranks a role's findings, escalation paths and neighbouring risk, not the permissions it holds." + graphRiskNote,
		Params:      []string{},
		// The page band's floor (graphschema.ScoreBandMins), as the catalogue's
		// high-risk-roles example uses: TestHighRiskRolesUsesThePageBand.
		Query: `
MATCH (r:IamRole)
WHERE r.score >= 81
RETURN r
ORDER BY r.score DESC
LIMIT 50`,
	},
	{
		Name:        "repos_deploying_to_k8s",
		Description: "GitHub repos that deploy directly to Kubernetes — CI/CD pipeline to cluster attack surface",
		Params:      []string{},
		// DeploysTo is FROM Repo TO K8sWorkload (schema.go), never generic Asset.
		// k8s_service is dropped from the type filter: it's NOT in
		// graphstore.assetTypeToNode's K8sWorkload mapping, so it can never appear
		// as a DeploysTo destination.
		Query: `
MATCH (repo:Repo)-[d:DeploysTo]->(app:K8sWorkload)
WHERE app.type IN ['k8s_deployment', 'k8s_pod']
RETURN repo, d, app
ORDER BY app.score DESC
LIMIT 50`,
	},
	{
		Name:        "databases_reachable_from_internet",
		Description: "Databases and caches whose security group admits an internet-exposed asset's security group (self-references included) — lateral movement into datastores. Only security-group-referencing rules are modelled: a CIDR rule covering the entry's private address is not.",
		Params:      []string{},
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[:ConnectedViaSG]->(src:Asset)
MATCH (dst:Asset)-[a:AllowsFrom]->(src)
MATCH (db:Asset)-[:ConnectedViaSG]->(dst)
WHERE db.id <> entry.id
  AND db.type IN ['rds_instance', 'elasticache_cluster', 'redshift_cluster']
RETURN entry, src, a, dst, db
ORDER BY db.score DESC
LIMIT 40`,
	},
	{
		Name:        "gcp_oidc_federation",
		Description: "GitHub repos with GCP Workload Identity Federation — CI/CD direct to GCP",
		Params:      []string{},
		Query: `
MATCH (repo:Repo)-[f:FederatedAccess]->(sa:IamRole)
WHERE sa.type = 'gcp_service_account' OR sa.provider = 'gcp'
RETURN repo, f, sa
ORDER BY sa.score DESC
LIMIT 50`,
	},

	// --- graph-unique high-value attack path queries ---

	{
		Name:        "repos_deploying_to_exposed_assets",
		Description: "Source repos that deploy directly to internet-exposed K8s workloads",
		Params:      []string{},
		// exposed is INT32 — use = 1 not = true.
		// DeploysTo is FROM Repo TO K8sWorkload (schema.go), not generic Asset.
		Query: `
MATCH (r:Repo)-[:DeploysTo]->(w:K8sWorkload)
MATCH (w)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
RETURN r, w
LIMIT 25`,
	},
	{
		Name:        "org_exposed_assets",
		Description: "Internet-exposed assets owned by a specific GitHub org — all deploy paths (K8s workloads + direct services)",
		Params:      []string{"org"},
		// $org is the GitHub org prefix, e.g. "acme-corp" — the "org/repo" form lives on
		// Repo.id, NOT Repo.name (Repo.name is the bare repo name, e.g. "api-service").
		// exposed is INT32 — use = 1 not = true.
		Query: `
MATCH (r:Repo)-[:DeploysTo]->(w:K8sWorkload)
MATCH (w)-[:ExposedToInternetK8sWorkload]->(:Asset {id: 'internet'})
WHERE r.id STARTS WITH $org
RETURN r, w
ORDER BY w.score DESC
LIMIT 50`,
	},
	{
		Name:        "iac_orphan_lbs",
		Description: "Internet-exposed load balancers not deployed-to by any source repo — no IaC ownership, potential dead weight",
		Params:      []string{},
		// DeploysToService is Repo→Asset. An LB with no incoming DeploysToService edge has no
		// repo claiming ownership. Combined with internet exposure this is a hygiene signal:
		// either a forgotten LB (cost + attack surface) or one managed outside of tracked IaC.
		// NOT patterns use typed :Asset / :Repo endpoints so each names exactly one rel table.
		Query: `
MATCH (lb:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE lb.type IN ['load_balancer', 'gcp_forwarding_rule', 'network_load_balancer']
  AND NOT (:Repo)-[:DeploysToService]->(lb)
RETURN lb
ORDER BY lb.score DESC
LIMIT 50`,
	},
	{
		Name:        "github_oidc_high_risk_chain",
		Description: "GitHub repos with OIDC access to a role that can assume a high-risk role (graph risk score >= 60, 2-hop)." + graphRiskNote,
		Params:      []string{},
		// Two explicit MATCH hops — no variable-length path, no multi-label edge return.
		Query: `
MATCH (repo:Repo)-[:FederatedAccess]->(role:IamRole)
MATCH (role)-[:CanAssume]->(target:IamRole)
WHERE target.score >= 60
RETURN repo, role, target
LIMIT 25`,
	},
	{
		Name:        "exposed_assets_with_high_risk_roles",
		Description: "Internet-exposed assets executing as high-risk IAM roles (graph risk score >= 70)." + graphRiskNote,
		Params:      []string{},
		// exposed (INT32). ExecutesAs and HasRole are Asset->IamRole.
		Query: `
MATCH (a:Asset)-[:ExecutesAs|HasRole]->(r:IamRole)
MATCH (a)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE r.score >= 70
RETURN a, r
LIMIT 30`,
	},
	{
		Name:        "two_hop_privesc_from_internet",
		Description: "2-hop escalation chain: internet entry point -> IAM role -> high-risk role (graph risk score >= 70)." + graphRiskNote,
		Params:      []string{},
		// Three explicit MATCH hops. No variable-length paths — each hop is a
		// separate MATCH statement.
		Query: `
MATCH (entry:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
MATCH (entry)-[:ExecutesAs|HasRole]->(role:IamRole)
MATCH (role)-[:CanAssume]->(target:IamRole)
WHERE target.score >= 70
RETURN entry, role, target
LIMIT 25`,
	},

	// --- graph-unique queries (attack-path correlation no generic asset-
	// inventory tool without a native graph engine can express) ---
	// These leverage the enriched risk scores, SBOM, KEV signals, and multi-cloud
	// correlation that flat per-account asset lists cannot express.

	{
		Name:        "prioritised_scan_targets",
		Description: "Internet-exposed assets ranked by graph risk score instead of blind 'scan everything'." + graphRiskNote,
		Params:      []string{},
		// This query orders by enriched risk score so the highest-blast-radius,
		// KEV-affected, publicly-exploited assets get scanned first, rather than
		// scanning all exposed assets in flat per-account lists.
		Query: `
MATCH (a:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE a.score > 0
RETURN a
ORDER BY a.score DESC
LIMIT 100`,
	},
	{
		Name:        "unprotected_internet_facing_lbs",
		Description: "Load balancers and forwarding rules exposed to the internet with no security group or firewall protection",
		Params:      []string{},
		// We detect this by checking for absence of ConnectedViaSG/ProtectedBy outbound edges —
		// works for both AWS (SG) and GCP (firewall tag) in one query.
		// NOT patterns use a typed :Asset destination so each names exactly one rel table.
		Query: `
MATCH (lb:Asset)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE lb.type IN ['load_balancer', 'gcp_forwarding_rule']
  AND NOT (lb)-[:ConnectedViaSG]->(:Asset)
  AND NOT (lb)-[:ProtectedBy]->(:Asset)
RETURN lb
ORDER BY lb.score DESC
LIMIT 50`,
	},
	{
		Name:        "zombie_lbs",
		Description: "Zombie load balancers: DNS resolves to them, internet-exposed, but no IaC repo owns them and no SG/firewall protection — scan-only traffic pattern",
		Params:      []string{},
		// Four-signal zombie pattern (any one is suspicious; all four together = almost certainly dead):
		//   1. DnsPointsTo: a DNS record resolves to this LB — it is reachable by name
		//   2. ExposedToInternet: the LB accepts inbound traffic from the internet node
		//   3. NOT DeploysToService inbound: no tracked repo deploys to it — no IaC owner
		//   4. NOT ConnectedViaSG/ProtectedBy outbound: no SG or cert attached
		// Legitimate LBs normally have at minimum a repo and a security group. Zombies have DNS
		// but no owner — they sit collecting scanner probes, not legitimate requests.
		// NOT patterns use typed :Asset/:Repo endpoints so each names exactly one rel table.
		Query: `
MATCH (dns:Asset)-[:DnsPointsTo]->(lb:Asset)
MATCH (lb)-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE lb.type IN ['load_balancer', 'gcp_forwarding_rule', 'network_load_balancer']
  AND NOT (:Repo)-[:DeploysToService]->(lb)
  AND NOT (lb)-[:ConnectedViaSG]->(:Asset)
  AND NOT (lb)-[:ProtectedBy]->(:Asset)
RETURN dns, lb
ORDER BY lb.score DESC
LIMIT 50`,
	},
	{
		Name:        "kev_packages_on_exposed_assets",
		Inventory:   true,
		Description: "Packages with CISA KEV CVEs running on internet-exposed assets, joined via our SBOM data",
		Params:      []string{},
		// Accesses is Asset->Asset only — Package cannot be its source.
		// RunsPackage (Asset->Package) is the correct rel for asset-to-package traversal.
		// Package.has_kev (INT32) is populated by supply-chain feeds.
		Query: `
MATCH (app:Asset)-[:RunsPackage]->(pkg:Package)
MATCH (app {exposed: 1})-[:ExposedToInternet]->(:Asset {id: 'internet'})
WHERE pkg.has_kev = 1
RETURN app, pkg
ORDER BY app.score DESC
LIMIT 50`,
	},
	{
		Name: "expiring_certs_on_exposed_services",
		Description: "TLS certificates already expired or expiring within 14 days, expired first: each row's expired is true for a certificate past its expiry, and days_until_expiry is negative for it. " +
			"Not limited to exposed services, whatever the name says: no edge ties a certificate to the service it fronts. A certificate whose expiry was not read is left out.",
		Params: []string{},
		// No collector ever emits a service->cert edge — ProtectedBy is exclusively
		// instance-protected-by-firewall, never cert-protects-service. Certs stand
		// alone as Asset nodes with their own expiring_soon/days_until_expiry — query
		// those directly instead of joining through a relationship that doesn't exist.
		// days_until_expiry is 0 when expires_at was not read, so expires_at <> ''
		// keeps an unread expiry from reading as "expires today". An expired
		// certificate is the worse outage, so it is listed, not filtered out.
		Query: `
MATCH (cert:Asset)
WHERE cert.type IN ['k8s_certificate', 'acm_certificate', 'gcp_ssl_certificate']
  AND cert.expires_at <> ''
  AND cert.days_until_expiry <= 14
RETURN cert, cert.id AS id, cert.days_until_expiry AS days_until_expiry, cert.days_until_expiry < 0 AS expired
ORDER BY cert.days_until_expiry ASC
LIMIT 50`,
	},
	{
		Name:        "oidc_to_secret_attack_path",
		Description: "GitHub repos that can access GCP secrets via OIDC federation — full CI/CD to secret exfiltration path",
		Params:      []string{},
		// Requires AccessesSecret edges from GCP secret IAM collector.
		// Cross-domain path: GitHub Actions -> GCP service account -> secret.
		// This OIDC->SA->secret chain requires native graph traversal to express.
		// Two explicit MATCH hops (not chained) — consistent with every other multi-hop query here.
		Query: `
MATCH (repo:Repo)-[f:FederatedAccess]->(sa:IamRole)
MATCH (sa)-[s:AccessesSecret]->(sec:Asset)
WHERE sec.type = 'gcp_secret'
RETURN repo, f, sa, s, sec
ORDER BY sa.score DESC
LIMIT 50`,
	},
	{
		Name:        "cross_cloud_iam_lateral_movement",
		Description: "AWS Lambdas whose IAM role can assume a GCP service account — cross-cloud lateral movement path",
		Params:      []string{},
		Query: `
MATCH (workload:Asset)-[:ExecutesAs]->(awsRole:IamRole)
MATCH (awsRole)-[:CanAssume]->(gcpSA:IamRole)
WHERE workload.provider = 'aws'
  AND workload.type = 'lambda_function'
  AND gcpSA.provider = 'gcp'
RETURN workload, awsRole, gcpSA
ORDER BY gcpSA.score DESC
LIMIT 30`,
	},
}, append(attackChainQueries, githubInvestigationQueries...)...)
