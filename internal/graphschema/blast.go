package graphschema

// SentinelNodeTypes are the node types that stand for a concept rather than a
// resource: the internet an exposure edge points at, the wildcard secret a
// grant on every secret points at, and the DSPM data classifications. A walk
// that reaches one has not reached another asset, so blast-radius counts leave
// them out.
var SentinelNodeTypes = []string{"internet", "secret_wildcard", "data_class"}

var sentinelNodeTypeSet = sliceToSet(SentinelNodeTypes)

// IsSentinelNodeType reports whether nodes of the type are sentinels, not inventory.
func IsSentinelNodeType(assetType string) bool { return sentinelNodeTypeSet[assetType] }

// BlastDepth is how deep a blast-radius walk goes from a seed with no
// identity indirection; BlastDepthFor gives the depth for a given seed.
const BlastDepth = 2

// BlastDepthK8sWorkload is the depth for a Kubernetes workload seed: a pod
// reaches its cloud identity through its service account (pod →executes_as→
// service account →executes_as→ role → resource), one hop more than a VM or
// a function that executes as the role directly.
const BlastDepthK8sWorkload = 3

// BlastDepthBySeed asks a blast-radius walk to pick the depth from its seed's
// type (BlastDepthFor), for a caller that holds only the seed's id.
const BlastDepthBySeed = 0

// BlastDepthFor is the blast-radius depth for a seed of the given type. Every
// tool sizes a seed's reach at this one depth, so two views of the same asset
// cannot show two counts.
func BlastDepthFor(assetType string) int {
	if LabelForAssetType(assetType) == NodeK8sWorkload {
		return BlastDepthK8sWorkload
	}
	return BlastDepth
}

// blastSinkTypes are asset types no edge leads an attacker out of, other than
// towards a sentinel: every edge they carry either ends at them or ends at a
// concept. Their walk can only report zero, which is not a measurement of
// what holding one reaches. Each entry says what is missing. graphstore's
// TestBlastSinkTypesMatchProducers pins this set to the producer triples.
var blastSinkTypes = map[string]string{
	"package":                   "a package is only the destination of runs_package and depends_on; no producer emits the runs_in it could leave by",
	"elastic_ip":                "no edge records the instance or network interface an Elastic IP is associated with",
	"iam_policy":                "a policy is only the destination of has_policy and allows_action; its reach is that of the principals holding it",
	"dns_zone":                  "a zone is only the destination of member_of_zone",
	"k8s_role":                  "a role is only the destination of binds; its reach is that of the subjects bound to it",
	"k8s_cluster_role":          "a cluster role is only the destination of binds; its reach is that of the subjects bound to it",
	"github_workflow_reference": "a workflow reference is only the destination of github_workflow_call",
	"exposed_secret":            "a leaked secret is only the destination of holds_secret; what it unlocks is not modelled",
	"gcp_secret":                "a secret's only outgoing edge is to a data class; what it unlocks is not modelled",
	"gcs_bucket":                "a bucket's only outgoing edge is to a data class; what its contents reach is not modelled",
	"azure_public_ip":           "its only edge is its internet exposure; no edge records what the address fronts",
	"container":                 "a container is only the destination of runs_container; it carries no identity of its own"}

// BlastUnwalkedReason returns why the ClickHouse blast-radius walk, which
// follows every graph_edges type in its attack direction, cannot measure the
// reach of an asset of this type, or "" when it can.
func BlastUnwalkedReason(assetType string) string {
	return unwalkedReason(assetType, false)
}

// EngineBlastUnwalkedReason is BlastUnwalkedReason for the graph engine's
// walk, which follows only the loaded rels. A type the engine cannot walk but
// ClickHouse can is ClickHouse's to answer.
func EngineBlastUnwalkedReason(assetType string) string {
	return unwalkedReason(assetType, true)
}

func unwalkedReason(assetType string, engine bool) string {
	if why, ok := blastSinkTypes[assetType]; ok {
		return why
	}
	return blastUnwalkedLabel(LabelForAssetType(assetType), engine)
}

// EngineBlastUnwalkedLabelReason is EngineBlastUnwalkedReason for a reader
// that knows a node's label but not its asset type. It cannot see
// blastSinkTypes, so a reader that can learn the type must use the type.
func EngineBlastUnwalkedLabelReason(label string) string {
	return blastUnwalkedLabel(label, true)
}

func blastUnwalkedLabel(label string, engine bool) string {
	if engine && !engineExitLabels[label] {
		return "no loaded relationship leads out of a " + label + " node"
	}
	if !engine && !walkExitLabels[label] {
		return "no relationship leads out of a " + label + " node"
	}
	return ""
}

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

// engineExitLabels are the labels the engine walk can leave along a loaded
// rel; walkExitLabels the labels the ClickHouse walk can leave along any rel.
var engineExitLabels, walkExitLabels = attackExitLabels(true), attackExitLabels(false)

func attackExitLabels(loadedOnly bool) map[string]bool {
	out := map[string]bool{}
	for _, e := range EdgeTypes {
		dir := AttackDirection(e.Type)
		if dir == DirNone {
			continue
		}
		for _, name := range append([]string{e.Rel}, e.Reroutes...) {
			r, ok := RelByName(name)
			if !ok || (loadedOnly && !r.Loaded) {
				continue
			}
			if dir != DirReverse {
				out[r.From] = true
			}
			if dir != DirForward {
				out[r.To] = true
			}
		}
	}
	return out
}
