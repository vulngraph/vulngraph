package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// engineBlastMaxNodes caps the blast walk node budget — mirrors asset.maxNodeBudget.
const engineBlastMaxNodes = 500

// signalGraph is the graph engine surface engineGraphCtx needs.
// *graphstore.Service satisfies it. Narrowed to an interface (rather than the
// concrete type) so a not-found NodeSignals response can be exercised in a unit
// test without a live graph engine connection.
type signalGraph interface {
	Ready() bool
	TryNodeSignals(ctx context.Context, id string) (graphstore.NodeSignals, error)
}

// ─── Fingerprint context from the graph engine ───────────────────────────────────────────

// engineGraphCtx implements jobs.GraphContextProvider using graph engine node signals
// instead of CH queries. The enrichment fingerprint fires on EVERY enrich job
// (including cache-hit no-ops), so making it graph-engine-backed eliminates 2 CH reads
// per job across every finding every sweep.
type engineGraphCtx struct {
	graph signalGraph
	// fallbacks when the graph engine is not ready or returns an error
	assetsFallback interface {
		IsExposedEdge(ctx context.Context, assetID string) (bool, error)
	}
	findingsFallback interface {
		ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
	}
}

// SignalGeneration lets the enrichment drift sweep skip a pass while the graph
// serves the signals a completed pass already checked. A graph that cannot
// report one is treated as unknown, which never skips.
func (g *engineGraphCtx) SignalGeneration() (uint64, bool) {
	source, ok := g.graph.(interface{ SignalGeneration() (uint64, bool) })
	if !ok {
		return 0, false
	}
	return source.SignalGeneration()
}

// TakeSignalDelta names the resources whose graph inputs changed, so the
// drift sweep can recheck only their findings. See
// graphstore.Service.TakeSignalDelta.
func (g *engineGraphCtx) TakeSignalDelta(since uint64) ([]string, uint64, bool) {
	source, ok := g.graph.(interface {
		TakeSignalDelta(uint64) ([]string, uint64, bool)
	})
	if !ok {
		return nil, 0, false
	}
	return source.TakeSignalDelta(since)
}

func (g *engineGraphCtx) IsExposedEdge(ctx context.Context, resourceID string) (bool, error) {
	if g.graph.Ready() {
		// TryNodeSignals (non-blocking): a cache hit is free; on a miss it returns
		// ErrPoolBusy immediately when the pool is saturated rather than blocking
		// the enrich queue. Both fingerprint lookups (IsExposed + PrivescBucket)
		// share the same cached NodeSignals result. Any error → ClickHouse fallback
		// (authoritative), so a busy pool never mis-fingerprints.
		//
		// err==nil alone is not enough: nodeSignalByID only queries Asset/IamRole,
		// so a resourceID it can't find (pruned by filterEngineAssets, not yet loaded
		// mid-rebuild, or simply not an Asset/IamRole) returns a nil error with the
		// Go zero-value NodeSignals — Exposed=false. Trusting that would fingerprint
		// a genuinely exposed resource as clean and permanently cache the false
		// negative. InternetHops==ReachUnknown is NodeSignals' own "not found /
		// couldn't determine" sentinel (see the field doc on service.go) — the same
		// check InternetHops() below already applies before trusting its result.
		sig, err := g.graph.TryNodeSignals(ctx, resourceID)
		if err == nil && sig.InternetHops != graphstore.ReachUnknown {
			return sig.Exposed, nil
		}
	}
	return g.assetsFallback.IsExposedEdge(ctx, resourceID)
}

// InternetHops reports the resource's transitive internet reachability from the
// The graph engine node signal (see graphstore reach.go). ok=false means "unknown" (graph not
// ready, pool busy, or node not found) — the reachability source contributes
// nothing rather than guess, so absence of data never promotes or demotes. There
// is deliberately no ClickHouse fallback: a per-finding reverse BFS in CH is
// exactly the cost the graph engine signal exists to avoid.
func (g *engineGraphCtx) InternetHops(ctx context.Context, resourceID string) (int, bool, error) {
	if !g.graph.Ready() {
		return 0, false, nil
	}
	sig, err := g.graph.TryNodeSignals(ctx, resourceID)
	if err != nil {
		return 0, false, err
	}
	if sig.InternetHops == graphstore.ReachUnknown {
		return 0, false, nil // node not an Asset/IamRole or absent
	}
	return sig.InternetHops, true, nil
}

func (g *engineGraphCtx) PrivescBucket(ctx context.Context, resourceID string) (string, error) {
	if g.graph.Ready() {
		// See the not-found guard comment on IsExposedEdge above: err==nil is not
		// "found" for nodeSignalByID, and trusting a not-found PrivescCount=0
		// zero-value here would fingerprint a resource with real ciem_privesc
		// findings as having none, permanently caching the false negative.
		sig, err := g.graph.TryNodeSignals(ctx, resourceID)
		if err == nil && sig.InternetHops != graphstore.ReachUnknown {
			return enrichcache.PrivescBucketFor(sig.PrivescCount), nil
		}
	}
	// Fall back to CH: load all findings for the resource and count ciem_privesc.
	findings, err := g.findingsFallback.ByResourceIDs(ctx, []string{resourceID})
	if err != nil {
		return "0", err
	}
	// Open findings only, as the graph's own count is: a bucket that counted
	// resolved ones would change whenever a lookup moved between the two paths.
	count := 0
	for _, f := range findings {
		if f.Type == "ciem_privesc" && !f.Resolved() {
			count++
		}
	}
	return enrichcache.PrivescBucketFor(count), nil
}

// engineBlastProvider implements respond.BlastRadiusProvider using the retained
// Go-side adjacency (graphstore.blastAdjacency, built at sync time from the same
// edge slice SyncFromSources already has — see graphstore/blast_adjacency.go)
// for the graph traversal, and ClickHouse for the seed asset's provenance fields
// (Tags, Metadata, DiscoveredAt, LastSeen — not carried by the retained
// adjacency either, matching what the graph-engine-backed path it replaces carried).
//
// This replaces many sequential ClickHouse graph_edges BFS queries per
// enrichment with a couple of in-memory map lookups. Falls back to
// asset.Service.BlastRadius when the retained adjacency has not been built yet
// (startup, before the first successful sync) or when the seed is not a node in
// it (pruned by filterEngineAssets, or genuinely unknown).
//
// The dependency is a narrow interface rather than the concrete service so the
// fall-back decisions above are unit-testable. *graphstore.Service and
// *asset.Service satisfy blastGraph/blastAssets.
type engineBlastProvider struct {
	graph  blastGraph
	assets blastAssets
}

// blastGraph is the retained-adjacency surface engineBlastProvider needs.
// *graphstore.Service satisfies it.
type blastGraph interface {
	// BlastSeed resolves seedID to its asset representation, or ok=false when
	// seedID is not a loaded node (pruned, unknown, or no build has completed
	// yet) — the caller falls back to the ClickHouse BFS.
	BlastSeed(seedID string) (asset.Asset, bool)
	// TryBlastExpand returns the outbound edges and reached-node assets for
	// the given frontier, or ok=false when the retained adjacency has not been
	// built yet — the caller falls back to the ClickHouse BFS.
	TryBlastExpand(ids []string) (edges []asset.Edge, nodes []asset.Asset, lowerBound, ok bool)
}

// blastAssets is the ClickHouse surface engineBlastProvider falls back to.
// *asset.Service satisfies it.
type blastAssets interface {
	BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
	ResolveID(ctx context.Context, identifier string) (string, error)
	// BlastCorrelated vouches for the adjacency's walk: the adjacency is
	// loaded from the same graph_edges, so with no current correlation sweep
	// behind the seed its answer is unmeasured, as the ClickHouse walk's is.
	BlastCorrelated(ctx context.Context, id string) error
	// ByIDs reads the current rows of ids (argMax per id), as the ClickHouse
	// walk hydrates its members.
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
}

// ResolveID canonicalizes a finding's ResourceID to an asset ID. Delegated to
// the asset service (ClickHouse): the graph engine's MatchSeed is ID-keyed, so it cannot
// resolve the name-keyed identifiers this exists to handle.
func (k *engineBlastProvider) ResolveID(ctx context.Context, identifier string) (string, error) {
	return k.assets.ResolveID(ctx, identifier)
}

// BlastRadius returns the connected graph for seedID using the retained
// Go-side adjacency (graphstore.blastAdjacency). Falls back to CH BFS when
// that adjacency has not been built yet (startup, before the first successful
// sync) or when a hop reports it is unavailable, avoiding long stalls that a
// busy the graph engine pool could otherwise cause. Seed asset is resolved from the
// retained adjacency (zero CH reads). It carries Provider, AccountID, Region
// but not Tags/Metadata (owner/env tags), so provenance omits team/environment
// — acceptable for the reasoning decide path, and unchanged from the graph-engine-backed
// path this replaces.
func (k *engineBlastProvider) BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error) {
	// A seed MISS is not "no blast radius": the retained adjacency is built
	// from the same filtered node set the graph engine was, and filterEngineAssets prunes
	// every asset with no retention edge and no risk score — a real population
	// that can still carry open findings. Returning the walk's empty result for
	// those would hand respond.Decide a typeless one-asset blast radius with a
	// nil error, silently under-reporting exposure for a live compromise.
	// Delegate to the ClickHouse BFS instead — the authoritative answer.
	seed, ok := k.graph.BlastSeed(seedID)
	if !ok {
		log.FromContext(ctx).Debug().Str("seed_id", seedID).
			Msg("engine_blast: seed not in the retained adjacency (pruned, unknown, or not yet built), falling back to CH BFS")
		return k.assets.BlastRadius(ctx, seedID, maxDepth)
	}
	// A seed type no walk can leave has no reach to measure here. ClickHouse
	// owns that answer (asset.ErrBlastUnwalkable), so the two paths cannot
	// disagree about it.
	if asset.BlastUnwalkable(seed.Type, seedID) != nil {
		return k.assets.BlastRadius(ctx, seedID, maxDepth)
	}
	if maxDepth <= 0 {
		maxDepth = graphschema.BlastDepthFor(seed.Type)
	}

	// Iterative expansion at depth maxDepth over the retained in-memory
	// adjacency — a couple of map lookups per hop, far cheaper than the
	// sequential per-node CH BFS it replaces.
	seen := map[string]bool{seedID: true}
	frontier := []string{seedID}
	allAssets := []asset.Asset{seed}
	var allEdges []asset.Edge
	var sentinels []asset.Asset

	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		kEdges, kNodes, lowerBound, ok := k.graph.TryBlastExpand(frontier)
		if !ok {
			log.FromContext(ctx).Warn().
				Str("seed_id", seedID).Int("depth", depth).
				Msg("engine_blast: retained adjacency unavailable mid-walk, falling back to CH BFS")
			return k.assets.BlastRadius(ctx, seedID, maxDepth)
		}
		if lowerBound {
			// The adjacency dropped an edge to a pruned asset here, so what it
			// reaches is a lower bound. ClickHouse holds the pruned assets; when
			// it fails too the walk errors and the radius is unmeasured, never
			// a count that reads as complete.
			log.FromContext(ctx).Debug().Str("seed_id", seedID).Int("depth", depth).
				Msg("engine_blast: adjacency lost neighbours to pruning, falling back to CH BFS")
			return k.assets.BlastRadius(ctx, seedID, maxDepth)
		}

		var nextFrontier []string
		for _, n := range kNodes {
			if seen[n.ID] {
				continue
			}
			seen[n.ID] = true
			nextFrontier = append(nextFrontier, n.ID)
			if graphschema.IsSentinelNodeType(n.Type) {
				sentinels = append(sentinels, n)
				continue
			}
			allAssets = append(allAssets, n)
			if len(allAssets) >= engineBlastMaxNodes {
				return k.correlated(ctx, asset.BlastRadius{
					SeedID: seedID, Assets: allAssets, Edges: allEdges, Sentinels: sentinels,
					MaxDepth: maxDepth, Truncated: true,
				})
			}
		}

		allEdges = append(allEdges, kEdges...)
		frontier = nextFrontier
	}

	// A seed with no walkable neighbour is "touches nothing" only if the
	// topology that produced it is complete. The retained adjacency drops edges
	// whose far endpoint was pruned, so its empty answer can contradict the
	// authoritative ClickHouse graph (two for the finding context, zero for the
	// decision). ClickHouse confirms it; when the seed is missing there too the
	// walk errors, and the caller reports the radius as unmeasured.
	if len(allAssets) == 1 {
		log.FromContext(ctx).Debug().Str("seed_id", seedID).
			Msg("engine_blast: adjacency found no neighbours, confirming with the CH BFS")
		return k.assets.BlastRadius(ctx, seedID, maxDepth)
	}

	return k.correlated(ctx, asset.BlastRadius{
		SeedID: seedID, Assets: allAssets, Edges: allEdges, Sentinels: sentinels, MaxDepth: maxDepth,
	})
}

// correlated returns an adjacency walk only when a current correlation sweep
// stands behind its seed; otherwise the seed alone and the stale error, as the
// ClickHouse walk answers it.
func (k *engineBlastProvider) correlated(ctx context.Context, br asset.BlastRadius) (asset.BlastRadius, error) {
	if err := k.assets.BlastCorrelated(ctx, br.SeedID); err != nil {
		return asset.BlastRadius{SeedID: br.SeedID, Assets: br.Assets[:1], MaxDepth: br.MaxDepth}, fmt.Errorf("engine blast: %w", err)
	}
	// The ClickHouse walk decides it from the same assets (asset.BlastRadiusDir).
	br.LowerBound = asset.BlastLowerBoundOf(br.Assets)
	k.hydrateMembers(ctx, &br)
	return br, nil
}

// hydrateMembers reads the walk's members' rows (bounded by
// engineBlastMaxNodes) for what the adjacency does not carry: their tags,
// metadata and public IP, from which a decision's evidence tells a production
// database or a public load balancer from a pod (respond.blastKinds), as it
// does over the ClickHouse walk. A member with no row keeps its adjacency
// facts, as the ClickHouse walk keeps a stub. A failed read leaves the radius
// measured but its members' kinds unknown (MemberFactsUnread), never
// "unknown environment, not public".
func (k *engineBlastProvider) hydrateMembers(ctx context.Context, br *asset.BlastRadius) {
	if len(br.Assets) <= 1 {
		return
	}
	ids := make([]string, 0, len(br.Assets)-1)
	for _, a := range br.Assets[1:] {
		ids = append(ids, a.ID)
	}
	rows, err := k.assets.ByIDs(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("seed_id", br.SeedID).Int("members", len(ids)).
			Msg("engine_blast: member rows unreadable — their environment and public access are unknown")
		br.MemberFactsUnread = true
		return
	}
	byID := make(map[string]asset.Asset, len(rows))
	for _, r := range rows {
		byID[r.ID] = r
	}
	for i := 1; i < len(br.Assets); i++ {
		if r, ok := byID[br.Assets[i].ID]; ok {
			br.Assets[i].Tags, br.Assets[i].Metadata, br.Assets[i].PublicIP = r.Tags, r.Metadata, r.PublicIP
		}
	}
}

// ─── Supply-chain exposure via the graph engine ──────────────────────────────────────────

// engineDeployGraph implements enrich.EngineDeployGraph using a direct graph engine Cypher
// query for the DeploysTo relationship (Repo→Asset). Neighbors() only covers
// Asset→X and IamRole→X patterns in neighborRels — Repo→Asset is excluded,
// so Neighbors({"DeploysTo"}) would always return zero results and silently
// fall back to CH. DeployedWorkloadExposed uses a typed Cypher query that
// traverses the DeploysTo rel table.
type engineDeployGraph struct {
	graph *graphstore.Service
}

// DeployedExposure returns whether any workload is deployed from the given repos
// and whether any such workload carries the Exposed signal (internet-facing).
func (k *engineDeployGraph) DeployedExposure(ctx context.Context, repoIDs []string) (anyDeployed, anyExposed bool, err error) {
	return k.graph.DeployedWorkloadExposed(ctx, repoIDs)
}
