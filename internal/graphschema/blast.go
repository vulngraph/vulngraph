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

// blastUnmodeledTypes are types that load under the catch-all Asset label, so
// the label derivation below calls them walkable, while no edge records what
// they front. Their walk can only return what points at them, never what an
// attacker holding them reaches. Each entry says what is missing.
var blastUnmodeledTypes = map[string]string{
	"elastic_ip": "no edge records the instance or network interface an Elastic IP is associated with",
}

// BlastUnwalkedReason returns why a blast-radius walk from an asset of this
// type cannot measure its reach, or "" when the graph walks it. A type is
// walked when some loaded rel lets an attacker leave its node label
// (AttackDirection over every edge type feeding the rel, reroutes included).
// A count of zero from an unwalked type is not a measurement.
func BlastUnwalkedReason(assetType string) string {
	if why, ok := blastUnmodeledTypes[assetType]; ok {
		return why
	}
	return BlastUnwalkedLabelReason(LabelForAssetType(assetType))
}

// BlastUnwalkedLabelReason is BlastUnwalkedReason for a reader that knows a
// node's label but not its asset type. It cannot see blastUnmodeledTypes, so
// a reader that can learn the type must use BlastUnwalkedReason.
func BlastUnwalkedLabelReason(label string) string {
	if !attackExitLabels[label] {
		return "no loaded relationship leads out of a " + label + " node"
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

// attackExitLabels are the node labels an attacker-direction walk can leave
// along at least one loaded rel.
var attackExitLabels = func() map[string]bool {
	out := map[string]bool{}
	for _, e := range EdgeTypes {
		dir := AttackDirection(e.Type)
		if dir == DirNone {
			continue
		}
		for _, name := range append([]string{e.Rel}, e.Reroutes...) {
			r, ok := RelByName(name)
			if !ok || !r.Loaded {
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
}()
