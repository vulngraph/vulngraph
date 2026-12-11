package graphstore

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// toxic_combo marks an internet-reachable workload that executes as an identity
// with a privilege-escalation path: the entry point of a "public + privesc"
// chain.
//
// The two halves live on DIFFERENT nodes. privesc_count counts ciem_privesc
// findings, which are filed on the principal, and a principal is never itself
// on the internet (INV-1). So the flag joins them across the "runs as" rels:
//
//	Asset       -[ExecutesAs | HasRole]->        IamRole
//	K8sWorkload -[ExecutesAsK8sWorkload]->       IamRole            (annotated pod)
//	K8sWorkload -[ExecutesAsK8sServiceAccount]-> ServiceAccount -[ExecutesAsK8sWorkload]-> IamRole
//
// The ServiceAccount in the last chain is itself an identity the pod executes
// as, so its own privesc_count counts too.
//
// The workload half is internet REACH (internet_hops 0..toxicMaxHops), not the
// `exposed` flag: `exposed` holds only for a confirmed direct entry (a load
// balancer, an ingress, a public instance), and the workloads that actually run
// as roles — a pod behind ingress→service, an ECS service behind its load
// balancer — sit one or two hops behind it.
//
// This is NOT the enrichment ToxicCombo source's bound (enrich/sources_graph.go).
// That source scores the identity's ciem_privesc finding and applies hops <= 2 to
// the identity; executes_as costs a hop, so it needs the workload at hop <= 1.
// This flag bounds the WORKLOAD at 2, one hop wider, and the two can disagree: a
// pod behind ingress → service (hop 2, its role at hop 3) is flagged here while
// its role's finding is not floored there.
//
// The flag stays on the entry point and is never set on an identity (an
// IdentityAssetTypes asset or a k8s_service_account): the node a person must
// close is the workload.
//
// Like every other node flag it has no unknown state: 0 means "not observed or
// not reachable within toxicMaxHops". A node whose reach was not measured
// (internet_hops -2) reads 0 too, so 0 is never a measurement of safety.

// toxicMaxHops is the furthest internet distance at which a workload still counts
// as reachable for toxic_combo. It bounds the workload, not its identity.
const toxicMaxHops = 2

// runsAsRel reports whether an edge loads into a rel that means "the source
// executes as the destination identity", including the K8sWorkload reroutes.
func runsAsRel(e asset.Edge) bool {
	if e.EdgeType != "executes_as" && e.EdgeType != "has_role" {
		return false
	}
	switch relTableForEdge(e) {
	case RelExecutesAs, RelHasRole, RelExecutesAsK8sWorkload, RelExecutesAsK8sServiceAccount:
		return true
	}
	return false
}

// runsAsIdentities maps every reachable workload (Asset or K8sWorkload label,
// not itself an identity, internet_hops 0..toxicMaxHops) to the identities it
// executes as: its direct runs-as destinations plus, for a ServiceAccount
// destination, that ServiceAccount's own runs-as destinations.
func runsAsIdentities(edges []asset.Edge, hops map[string]int) map[string][]string {
	if len(hops) == 0 {
		return nil
	}
	direct := map[string][]string{}
	saHop := map[string][]string{}
	for _, e := range edges {
		if e.SrcID == "" || e.DstID == "" || !runsAsRel(e) {
			continue
		}
		// A ServiceAccount is an identity a pod executes as (IdentityAssetTypes
		// leaves it out): its runs-as edges are the pod's second hop, and it is
		// never a candidate itself.
		if e.SrcType == "k8s_service_account" {
			saHop[e.SrcID] = append(saHop[e.SrcID], e.DstID)
			continue
		}
		if graphschema.IsIdentityType(e.SrcType) {
			continue
		}
		if h, ok := hops[e.SrcID]; !ok || h < 0 || h > toxicMaxHops {
			continue
		}
		if label := NodeLabelFor(e.SrcType); label == NodeAsset || label == NodeK8sWorkload {
			direct[e.SrcID] = append(direct[e.SrcID], e.DstID)
		}
	}
	out := make(map[string][]string, len(direct))
	for id, dsts := range direct {
		seen := map[string]bool{}
		var ids []string
		add := func(v string) {
			if v != id && !seen[v] {
				seen[v] = true
				ids = append(ids, v)
			}
		}
		for _, d := range dsts {
			add(d)
			for _, role := range saHop[d] {
				add(role)
			}
		}
		out[id] = ids
	}
	return out
}

// toxicCombo reports whether node id is a reachable workload that executes as an
// identity whose rollup carries a privilege-escalation finding. A nil rollup
// (the load digest's topology pass) yields false, which keeps the column out of
// the Topo half: it is a Signals-derived value refreshed by applySignals, over
// the reach overlay the last topology build stashed.
func (o reachOverlay) toxicCombo(id string, rollup map[string]NodeSignals) bool {
	for _, ident := range o.runsAs[id] {
		if rollup[ident].PrivescCount > 0 {
			return true
		}
	}
	return false
}
