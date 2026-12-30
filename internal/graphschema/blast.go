package graphschema

import (
	"slices"
	"strings"
)

// SentinelNodeTypes are the node types that stand for a concept rather than a
// resource: the internet an exposure edge points at, the wildcard secret a
// grant on every secret points at, and the DSPM data classifications. A walk
// that reaches one has not reached another asset, so blast-radius counts leave
// them out.
var SentinelNodeTypes = []string{"internet", SecretWildcardNodeType, "data_class"}

var sentinelNodeTypeSet = sliceToSet(SentinelNodeTypes)

// IsSentinelNodeType reports whether nodes of the type are sentinels, not inventory.
func IsSentinelNodeType(assetType string) bool { return sentinelNodeTypeSet[assetType] }

// The sentinel nodes' ids: one internet, one wildcard secret, and a data class
// per classification under DataClassIDPrefix. graphstore seeds them under
// these ids (TestSeededSentinelsAreSchemaSentinels).
const (
	InternetNodeID       = "internet"
	SecretWildcardNodeID = "secret:*"
	// SecretWildcardNodeType is the wildcard secret sentinel's asset type.
	SecretWildcardNodeType = "secret_wildcard"
	DataClassIDPrefix      = "dataclass:"
)

// IsSentinelNode reports whether a node is a sentinel, by its type or, for a
// node read without one (an edge endpoint no inventory row describes), by its id.
// A traversal never expands through one: every exposed asset shares the
// internet node, so a walk through it reaches the whole internet-facing estate.
func IsSentinelNode(id, assetType string) bool {
	return IsSentinelNodeType(assetType) || id == InternetNodeID || id == SecretWildcardNodeID ||
		strings.HasPrefix(id, DataClassIDPrefix)
}

// BlastDepth is how deep a blast-radius walk goes from a seed with no
// identity indirection; BlastDepthFor gives the depth for a given seed.
const BlastDepth = 2

// BlastDepthK8sWorkload is the depth for a Kubernetes pod or workload seed: a
// pod reaches its cloud identity through its service account (pod
// →executes_as→ service account →executes_as→ role → resource), one hop more
// than a VM or a function that executes as the role directly.
const BlastDepthK8sWorkload = 3

// BlastDepthBySeed asks a blast-radius walk to pick the depth from its seed's
// type (BlastDepthFor), for a caller that holds only the seed's id.
const BlastDepthBySeed = 0

// BlastDepthFor is the blast-radius depth for a seed of the given type. Every
// blast-radius reader walks a seed at this depth over the same edges
// (BlastWalked), so the depth cannot be why two views of an asset disagree.
func BlastDepthFor(assetType string) int {
	// A service account is already the pod's first hop: SA → role → resource.
	if LabelForAssetType(assetType) == NodeK8sWorkload && assetType != "k8s_service_account" {
		return BlastDepthK8sWorkload
	}
	return BlastDepth
}

// BlastWalked reports whether a blast-radius walk follows an edge type: an
// attacker step (AttackDirection is not none) that the graph engine loads (a
// synced tier and a loaded rel). The ClickHouse walk and the engine walk
// follow exactly this set, so for one seed and depth they count the same
// reach. The one exception: an edge type the registry does not know is
// followed, failing open like AttackDirection, and only the ClickHouse walk
// can follow it, since the engine loads registered types only. A new
// producer's edge therefore over-counts on ClickHouse rather than vanishing,
// until it is registered.
func BlastWalked(edgeType string) bool {
	walked, known := blastWalkedTypes[edgeType]
	if !known {
		return AttackDirection(edgeType) != DirNone
	}
	return walked
}

var blastWalkedTypes = func() map[string]bool {
	out := make(map[string]bool, len(EdgeTypes))
	for _, e := range EdgeTypes {
		out[e.Type] = AttackDirection(e.Type) != DirNone && e.Tier != TierUnsynced && !e.OnDemand && len(loadedRels(e)) > 0
	}
	return out
}()

func loadedRels(e EdgeType) []Rel {
	var out []Rel
	for _, name := range append([]string{e.Rel}, e.Reroutes...) {
		if r, ok := RelByName(name); ok && r.Loaded {
			out = append(out, r)
		}
	}
	return out
}

// blastSinkTypes are asset types no walked edge leads an attacker out of,
// other than towards a sentinel: every edge they carry either ends at them,
// ends at a concept, or is not an attacker step. Their walk can only report
// zero, which is not a measurement of what holding one reaches. Each entry
// says what is missing. graphstore's TestBlastSinkTypesMatchProducers pins
// this set to the producer triples.
var blastSinkTypes = map[string]string{
	"package":                   "a package has no blast radius of its own; its reach is that of the workloads running it",
	"elastic_ip":                "an Elastic IP has no blast radius of its own; its reach is that of the instance or network interface it is attached to (its metadata records their ids), which the walk does not follow from the address",
	"iam_policy":                "a policy has no blast radius of its own; its reach is that of the users and roles holding it",
	"dns_zone":                  "a DNS zone has no blast radius of its own; it only groups its records",
	"vpc":                       "a network has no blast radius of its own; it only contains resources, and peering is not a step an attacker takes",
	"k8s_role":                  "a Kubernetes role has no blast radius of its own; its reach is that of the accounts bound to it",
	"k8s_cluster_role":          "a Kubernetes cluster role has no blast radius of its own; its reach is that of the accounts bound to it",
	"k8s_deployment":            "a workload controller has no identity of its own; its reach is that of its pods",
	"k8s_statefulset":           "a workload controller has no identity of its own; its reach is that of its pods",
	"k8s_daemonset":             "a workload controller has no identity of its own; its reach is that of its pods",
	"k8s_job":                   "a workload controller has no identity of its own; its reach is that of its pods",
	"container_image":           "an image has no identity of its own; its reach is that of the workloads running it",
	"container":                 "a container has no identity of its own; its reach is that of the workload running it",
	"github_workflow_reference": "a workflow reference has no blast radius of its own; its reach is that of the workflows calling it",
	"exposed_secret":            "what a leaked secret unlocks is not recorded, so its reach cannot be measured",
	"secretsmanager_secret":     "what a secret unlocks is not recorded, so its reach cannot be measured",
	"ssm_parameter":             "what a parameter unlocks is not recorded, so its reach cannot be measured",
	"gcp_secret":                "what a secret unlocks is not recorded, so its reach cannot be measured",
	"s3_bucket":                 "what a bucket's contents unlock is not recorded, so its reach cannot be measured",
	"gcs_bucket":                "what a bucket's contents unlock is not recorded, so its reach cannot be measured",
	"dynamodb_table":            "what a table's contents unlock is not recorded, so its reach cannot be measured",
	"efs_file_system":           "what a file system's contents unlock is not recorded, so its reach cannot be measured",
	"azure_blob_container":      "what a blob container's contents unlock is not recorded, so its reach cannot be measured",
	"firestore_collection":      "what a collection's contents unlock is not recorded, so its reach cannot be measured",
	"cloudsql_instance":         "what a database's contents unlock is not recorded, so its reach cannot be measured",
	"azure_sql_server":          "what a database server's contents unlock is not recorded, so its reach cannot be measured",
	"azure_sql_database":        "what a database's contents unlock is not recorded, so its reach cannot be measured",
	"azure_public_ip":           "what a public IP address fronts is not recorded, so its reach cannot be measured",
	"azure_managed_identity":    "an Azure identity's role assignments are not recorded, so what it can reach cannot be measured",
	"azure_service_principal":   "an Azure identity's role assignments are not recorded, so what it can reach cannot be measured",
	"api_gateway":               "the functions and services an API gateway integrates with are not recorded, so its reach cannot be measured",
	"eks_cluster":               "a cluster's node groups, nodes, workloads and cluster role are not recorded as its edges, so its reach cannot be measured",
	"ecs_cluster":               "a cluster's services and tasks are not recorded as its edges, so its reach cannot be measured",
	"rds_cluster":               "a database cluster's security groups and what its contents unlock are not recorded, so its reach cannot be measured",
	"docdb_cluster":             "a database cluster's security groups and what its contents unlock are not recorded, so its reach cannot be measured",
	"cloudfront_distribution":   "the origins a distribution serves are not recorded, so its reach cannot be measured",
	"cloud_account":             accountReachReason,
}

// accountReachReason is why an account-level seed (the account, or its root
// principal) has no measurable blast radius.
const accountReachReason = "an account's reach is every resource in it, held by ownership, which the blast radius does not count"

// RootUserReachReason is why an account's root user has no measurable blast radius.
const RootUserReachReason = "the root user holds every permission in its account, so its reach is the whole account, which the blast radius does not count"

// AccountRootReason returns why a blast-radius walk cannot measure the reach
// of an account's root principal, or "" when id is not one. The AWS root user
// is an iam_user row (arn:<partition>:iam::<account>:root) with no policy or
// edge behind its authority: it holds every permission in the account
// implicitly, so the walk from it finds nothing, and that nothing is not a
// measurement.
func AccountRootReason(id string) string {
	if IsAWSAccountRoot(id) {
		return RootUserReachReason
	}
	return ""
}

// IsAWSAccountRoot reports whether id is the ARN of an AWS account's root
// user: arn:<partition>:iam::<account>:root.
func IsAWSAccountRoot(id string) bool {
	rest, ok := strings.CutPrefix(id, "arn:")
	if !ok {
		return false
	}
	_, rest, ok = strings.Cut(rest, ":")
	if !ok {
		return false
	}
	account, ok := strings.CutPrefix(rest, "iam::")
	if !ok {
		return false
	}
	account, ok = strings.CutSuffix(account, ":root")
	return ok && account != "" && !strings.Contains(account, ":")
}

// BlastUnwalkedSeedReason is BlastUnwalkedReason for one seed: it also
// declares the account-level principals (AccountRootReason) that share a
// walkable type with ordinary identities.
func BlastUnwalkedSeedReason(assetType, id string) string {
	if why := AccountRootReason(id); why != "" {
		return why
	}
	return BlastUnwalkedReason(assetType)
}

// BlastSinkReason returns why a structural walk (the asset page's out and
// both) from a seed of this type, or from an account's root, counts only a
// floor, or "": a blast sink whose reach exceeds its recorded edges
// (blastUnrecordedReach), what a secret or a bucket's contents unlock, what
// an image's or a controller's workloads reach. A sink that only groups or
// is held by others (a VPC, a DNS zone, a policy) has every structural edge
// recorded, so its walk is complete.
func BlastSinkReason(assetType, id string) string {
	if why := AccountRootReason(id); why != "" {
		return why
	}
	if !blastUnrecordedReach[assetType] {
		return ""
	}
	return blastSinkTypes[assetType]
}

// blastUnrecordedReach are the blastSinkTypes whose outward reach is more
// than the edges recorded from them. TestBlastUnrecordedReachAreSinks keeps
// each one a sink.
var blastUnrecordedReach = sliceToSet([]string{
	"exposed_secret", "secretsmanager_secret", "ssm_parameter", "gcp_secret",
	"s3_bucket", "gcs_bucket", "dynamodb_table", "efs_file_system", "azure_blob_container", "firestore_collection",
	"cloudsql_instance", "azure_sql_server", "azure_sql_database",
	"azure_managed_identity", "azure_service_principal", "api_gateway", "eks_cluster", "ecs_cluster",
	"rds_cluster", "docdb_cluster", "cloudfront_distribution", "cloud_account",
	"container_image", "container", "k8s_deployment", "k8s_statefulset", "k8s_daemonset", "k8s_job",
})

// BlastUnwalkedReason returns why a blast-radius walk cannot measure the
// reach of an asset of this type, or "" when it can.
func BlastUnwalkedReason(assetType string) string {
	if why, ok := blastSinkTypes[assetType]; ok {
		return why
	}
	if !exitLabels[LabelForAssetType(assetType)] {
		return "none of its relationships is a step an attacker can take, so it has no blast radius of its own"
	}
	return ""
}

// blastLowerBoundTypes are identity types a walk can leave, but only along
// part of what they grant: an AWS role, user or group reaches what has an edge
// (accesses_secret, can_assume and can_escalate_to onto inventoried roles), and
// nothing else. A walk that holds one counts at least what it reached, never
// all of it, so its radius is a lower bound. Azure identities, which carry no
// such edge at all, are blastSinkTypes instead. A GitHub workflow is a floor
// by its metadata, not its type (BlastLowerBoundReasonOf).
var blastLowerBoundTypes = map[string]string{
	"iam_role":  awsIdentityUnmodelled,
	"iam_user":  awsIdentityUnmodelled,
	"iam_group": awsIdentityUnmodelled,
}

// WorkflowSelfHostedJobsKey is the GitHub workflow metadata key the collector
// writes: the jobs that run on a self-hosted runner, a JSON list, "[]" when
// every job runs on a GitHub-hosted one. Absent, the workflow was not linted.
const WorkflowSelfHostedJobsKey = "lint_self_hosted_jobs"

// BlastLowerBoundMetadataKeys are the metadata keys a walk's floor reads
// (BlastLowerBoundReasonOf, and ExecRoleKey for BlastExecRoleMissingReason):
// a reader that builds a walk's floor must project them.
func BlastLowerBoundMetadataKeys() []string { return []string{WorkflowSelfHostedJobsKey, ExecRoleKey} }

// BlastLowerBoundReasonOf is BlastLowerBoundReason for an asset whose
// metadata is in hand. A GitHub workflow with a job on a self-hosted runner,
// or one whose runners were not read, is a floor: code a job runs there
// reaches the runner's host, its network and its credentials, which no edge
// models. A workflow whose every job runs on a GitHub-hosted runner is not.
func BlastLowerBoundReasonOf(assetType string, meta map[string]string) string {
	if why := BlastLowerBoundReason(assetType); why != "" {
		return why
	}
	if assetType == "github_workflow" && meta[WorkflowSelfHostedJobsKey] != "[]" {
		return BlastWorkflowRunnerNote
	}
	return ""
}

// BlastLowerBoundNote says what an AWS identity's lower-bound radius leaves
// out.
const BlastLowerBoundNote = awsIdentityUnmodelled

// BlastWorkflowRunnerNote is why a walk holding a GitHub workflow with a job
// on a self-hosted runner (or runners not read) is a lower bound.
const BlastWorkflowRunnerNote = "a workflow it holds runs a job on a self-hosted runner, or its runners were not read: " +
	"the runner's host, its network and the credentials on it are not modelled, and none of that is counted"

// BlastLowerBoundJoin joins the distinct non-empty reasons a walk's count is
// a floor, in order: every reason is named, so one never hides another.
func BlastLowerBoundJoin(reasons ...string) string {
	var out []string
	for _, r := range reasons {
		for _, part := range strings.Split(r, "; ") {
			if part != "" && !slices.Contains(out, part) {
				out = append(out, part)
			}
		}
	}
	return strings.Join(out, "; ")
}

// BlastUnresolvedTargetNote is why a walk through a load balancer's target
// group, or through a Classic Load Balancer, is a lower bound when the
// registrations or the balancer's listeners were not read, the group or a
// registered instance is not in the inventory, or a group registers an
// address no asset the walk reached holds: traffic reaches whatever holds
// that address, uncounted.
const BlastUnresolvedTargetNote = "a target group or Classic Load Balancer it holds or forwards to registers an address no inventoried asset the walk reached holds " +
	"(a pod, task or host outside the inventory), or its registrations or the balancer's listeners were not read, so what that traffic reaches is not counted"

// BlastSecretWildcardNote is why a walk that reaches the wildcard secret
// sentinel (SecretWildcardNodeID) is a lower bound: a grant on every secret
// reaches each secret of its account, and the sentinel stands in for all of
// them, so none is counted.
const BlastSecretWildcardNote = "a grant it reaches covers every secret (secret:*), and the secrets that grant can read are not counted"

// WithSecretWildcard names the wildcard secret grant first in a walk's floor
// reason, ahead of why (the walk's other floors, already in their order with
// the unconfirmed-images note last, or ""), each named once
// (BlastLowerBoundJoin).
func WithSecretWildcard(why string) string {
	return BlastLowerBoundJoin(BlastSecretWildcardNote, why)
}

// BlastNodeBudget is the reachable assets every blast walk may count, the
// seed not among them: the ClickHouse walk, the engine's count and its
// adjacency walk all stop there, so a walk cut short reads exactly this.
const BlastNodeBudget = 500

// BlastBudgetNote is why a walk that reached BlastNodeBudget is a lower bound.
const BlastBudgetNote = "the walk stopped at its 500-asset budget, so more may be reachable"

// BlastIdentityAlsoNote is the identity gap of a walk that was also cut at
// its budget.
const BlastIdentityAlsoNote = "an AWS identity's data-plane grants are also not modelled"

// BlastFloorReason is why a walk's count is a floor: cut says it stopped at
// the budget, why is every other reason the walk holds ("" for none). Both
// can hold at once, and then both are named, the identity gap shortened.
func BlastFloorReason(cut bool, why string) string {
	switch {
	case cut && why != "":
		return BlastLowerBoundJoin(BlastBudgetNote, strings.Replace(why, BlastLowerBoundNote, BlastIdentityAlsoNote, 1))
	case cut:
		return BlastBudgetNote
	}
	return why
}

// BlastLowerBoundNoteFor says why a stored lower-bound count is one when the
// record carries only the flag and the count (a decision recorded before its
// reason was stored). Every walk counts only what it reports against the
// budget, so a cut walk stores exactly the budget. Records that old predate
// every other floor reason but the AWS identity's unmodelled grants, so that
// is the reason given; a record made since stores its own.
func BlastLowerBoundNoteFor(count int) string {
	if count >= BlastNodeBudget {
		return BlastBudgetNote
	}
	return BlastLowerBoundNote
}

const awsIdentityUnmodelled = "data-plane access an AWS identity policy grants (S3, DynamoDB, KMS and the like) " +
	"and sts:AssumeRole grants on roles outside the inventory are not modelled"

// BlastInwardNote is why an inward walk (what reaches this asset) from a cloud
// resource is a lower bound: identity policies grant access the graph holds no
// edge for, so whoever reaches the resource that way is not walked.
const BlastInwardNote = "who reaches it through an identity policy grant (S3, DynamoDB, KMS and other data-plane access, " +
	"or an assume grant from outside the inventory) is not modelled; only the modelled edges into it are walked"

// blastInwardProviders are the clouds whose identity policies grant access
// that no edge models.
var blastInwardProviders = map[string]bool{"aws": true, "gcp": true, "azure": true}

// BlastInwardLowerBoundReason returns why an inward walk from an asset of this
// provider is a lower bound, or "" when every way in is modelled.
func BlastInwardLowerBoundReason(provider string) string {
	if blastInwardProviders[provider] {
		return BlastInwardNote
	}
	return ""
}

// BlastLowerBoundReason returns why a blast-radius walk that holds an asset of
// this type counts only a lower bound of its reach, or "" when the walk models
// its grants in full.
func BlastLowerBoundReason(assetType string) string { return blastLowerBoundTypes[assetType] }

// LabelForAssetType is the node label the loader gives an asset type: its
// NodeLabels entry, or the catch-all Asset label.
func LabelForAssetType(assetType string) string {
	if l, ok := assetTypeLabel[assetType]; ok {
		return l
	}
	return NodeAsset
}

var assetTypeLabel = func() map[string]string {
	out := map[string]string{}
	for _, n := range NodeLabels {
		for _, t := range n.AssetTypes {
			out[t] = n.Name
		}
	}
	return out
}()

// exitLabels are the node labels a blast walk can leave along a walked edge.
var exitLabels = func() map[string]bool {
	out := map[string]bool{}
	for _, e := range EdgeTypes {
		if !BlastWalked(e.Type) {
			continue
		}
		dir := AttackDirection(e.Type)
		for _, r := range loadedRels(e) {
			if dir != DirReverse {
				out[r.From] = true
			}
			if dir != DirForward {
				out[r.To] = true
			}
		}
	}
	return out
}()
