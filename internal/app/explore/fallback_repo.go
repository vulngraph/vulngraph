package explore

import "context"

// FallbackRepo prefers a primary repo (graph engine RPC) and falls back to a secondary
// (ClickHouse BFS) when the primary errors OR when it answers empty for an
// ID-keyed lookup — so the structured graph views stay up if the graph engine is
// briefly unavailable, and a node the graph engine does not hold (filterEngineAssets pruned it)
// is answered from the authoritative store instead of reported absent. See
// emptyIsMiss for why emptiness must be a miss here.
type FallbackRepo struct {
	primary  Repo
	fallback Repo
	obs      TierObserver // nil = no metric
}

// NewFallbackRepo wires a primary repo with a fallback. If primary is nil it
// returns the fallback directly (no wrapper overhead). observer is optional
// (pass at most one); nil or omitted disables the fall-through counter.
func NewFallbackRepo(primary, fallback Repo, observer ...TierObserver) Repo {
	if primary == nil {
		return fallback
	}
	r := &FallbackRepo{primary: primary, fallback: fallback}
	if len(observer) > 0 {
		r.obs = observer[0]
	}
	return r
}

func (r *FallbackRepo) MatchSeed(ctx context.Context, m NodeMatch, limit int) ([]Node, error) {
	if inventorySeed(m) {
		return r.fallback.MatchSeed(ctx, m, limit)
	}
	nodes, err := r.primary.MatchSeed(ctx, m, limit)
	if err != nil {
		return r.fallback.MatchSeed(ctx, m, limit)
	}
	if emptyIsMiss(len(nodes), m.IDs) {
		r.observe("seed")
		return r.fallback.MatchSeed(ctx, m, limit)
	}
	return nodes, nil
}

func (r *FallbackRepo) Neighbors(ctx context.Context, ids, edgeTypes []string, dir Direction) ([]Edge, []Node, bool, error) {
	edges, nodes, truncated, err := r.primary.Neighbors(ctx, ids, edgeTypes, dir)
	if err != nil {
		return r.fallback.Neighbors(ctx, ids, edgeTypes, dir)
	}
	if emptyIsMiss(len(edges), ids) {
		r.observe("neighbors")
		return r.fallback.Neighbors(ctx, ids, edgeTypes, dir)
	}
	return mergeInventoryNeighbors(ctx, r.fallback, ids, edgeTypes, dir, edges, nodes, truncated)
}

func (r *FallbackRepo) observe(op string) {
	if r.obs != nil {
		r.obs.ObserveGraphTierFallthrough(op)
	}
}

// TierObserver counts fall-throughs the graph engine caused by answering EMPTY
// rather than by failing. *obs.Metrics satisfies it (ObserveGraphTierFallthrough),
// declared here, not imported from internal/obs, so this domain stays free of
// an infra import.
//
// This is the only externally visible difference between "the graph does not
// contain this node" and "nothing is connected to this node", so it is the
// metric that proves emptyIsMiss is reached in a deployment.
type TierObserver interface {
	ObserveGraphTierFallthrough(op string)
}

// emptyIsMiss reports whether an empty-but-successful primary answer must be
// treated as a MISS and passed to the fallback instead of returned.
//
// The graph engine holds a filtered projection of ClickHouse: the load prunes
// any asset with no retention edge and no risk score, which includes large
// numbers of dns_record and dns_zone assets. Asking the engine about one of
// those ids returns zero rows and a nil error, byte-identical to "this id does
// not exist", while ClickHouse still holds the asset and its edges.
//
// Zero rows is a finding, not a pass: the honest move is to ask the
// authoritative store. Only ID-keyed lookups fall through. A selector seed
// (types/provider with no ids) is deliberately excluded: its empty answer
// means "no such assets in the traversable graph", which is true, and falling
// through would seed views with the isolated nodes the prune keeps out.
func emptyIsMiss(nodeCount int, ids []string) bool {
	return nodeCount == 0 && len(ids) > 0
}
