package asset

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

type blastWalk struct {
	nodes     []endpoint
	edges     []Edge
	truncated bool
}

// BlastRadiusDir performs a bounded BFS, then hydrates the selected nodes once.
// Traversal depends only on edge endpoints; hydration never changes its reach.
//
// An attacker-direction walk from a seed whose type the graph cannot walk
// (graphschema.BlastUnwalkedReason) is not run: it returns the seed alone and
// a *BlastUnwalkableError, because its empty reach would read as "touches
// nothing". Nor is a walk no current correlation sweep stands behind
// (SweepCovers): it returns the seed alone and a *BlastStaleError. Sentinel
// nodes the walk reaches go to Sentinels, never Assets.
func (s *Service) BlastRadiusDir(ctx context.Context, seedID string, maxDepth int, dir Direction) (BlastRadius, error) {
	seed, err := s.repo.GetAsset(ctx, seedID)
	if err != nil {
		return BlastRadius{}, fmt.Errorf("BlastRadius: seed: %w", err)
	}
	if maxDepth <= 0 {
		maxDepth = graphschema.BlastDepthFor(seed.Type)
	}
	result := BlastRadius{SeedID: seedID, Assets: []Asset{seed}, MaxDepth: maxDepth}
	if dir == DirAttack {
		if err := BlastUnwalkable(seed.Type); err != nil {
			return result, fmt.Errorf("BlastRadius: %w", err)
		}
	}
	walk, err := s.walkBlastRadius(ctx, seedID, maxDepth, dir)
	result.Edges, result.Truncated = walk.edges, walk.truncated
	if err != nil {
		return result, err
	}
	if len(walk.nodes) == 0 {
		return result, nil
	}
	ids := blastNodeIDs(walk.nodes)
	fetched, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		// A failed read is unmeasured, never a list of apparently valid stubs.
		return result, fmt.Errorf("BlastRadius: hydrate %d nodes: %w", len(ids), err)
	}
	assetByID := make(map[string]Asset, len(fetched))
	for _, a := range fetched {
		assetByID[a.ID] = a
	}
	for _, ep := range walk.nodes {
		a, ok := assetByID[ep.id]
		if !ok {
			a = Asset{ID: ep.id, Type: ep.typ}
		}
		if graphschema.IsSentinelNodeType(a.Type) {
			result.Sentinels = append(result.Sentinels, a)
			continue
		}
		result.Assets = append(result.Assets, a)
	}
	if dir == DirAttack && len(result.Assets) == 1 && len(result.Sentinels) > 0 {
		return result, fmt.Errorf("BlastRadius: %w", BlastOnlySentinels(seed.Type))
	}
	return result, nil
}

// BlastRadiusAccounts uses the identical traversal and node budget as the full
// walk, but reads only account IDs. Full asset metadata is unnecessary to count
// independent accounts and can be much wider than the graph itself.
func (s *Service) BlastRadiusAccounts(ctx context.Context, seedID string, maxDepth int) (BlastAccountCounts, error) {
	// The seed's type sets its depth and walkability; read only that, not the
	// full row, whose metadata can be far wider than the walk.
	seeds, err := s.repo.AccountTypesByIDs(ctx, []string{seedID})
	if err != nil {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: seed: %w", err)
	}
	seed, ok := seeds[seedID]
	if !ok {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: seed: %w", ErrNotFound)
	}
	if maxDepth <= 0 {
		maxDepth = graphschema.BlastDepthFor(seed.Type)
	}
	if err := BlastUnwalkable(seed.Type); err != nil {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: %w", err)
	}
	walk, err := s.walkBlastRadius(ctx, seedID, maxDepth, DirAttack)
	if err != nil {
		return BlastAccountCounts{}, err
	}
	// Validate the seed and read reachable accounts in the same current-version
	// lookup. An orphaned edge cannot make an absent seed look measured.
	ids := append(blastNodeIDs(walk.nodes), seedID)
	accounts, err := s.repo.AccountTypesByIDs(ctx, ids)
	if err != nil {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: hydrate: %w", err)
	}
	if _, ok := accounts[seedID]; !ok {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: seed: %w", ErrNotFound)
	}
	out := BlastAccountCounts{ByAccount: map[string]int{}, Truncated: walk.truncated}
	for i, ep := range walk.nodes {
		// Classified as the full walk does: by the hydrated type, else the
		// edge's endpoint type for a node with no asset row.
		typ := ep.typ
		if at, ok := accounts[ep.id]; ok {
			typ = at.Type
		}
		if graphschema.IsSentinelNodeType(typ) {
			continue
		}
		out.Total++
		key := accounts[ep.id].AccountID
		if key == "" {
			// The full walk includes its seed at index zero. Preserve its
			// singleton keys so the summary has exactly the same distribution.
			key = fmt.Sprintf("__singleton_%d", i+1)
		}
		out.ByAccount[key]++
	}
	if out.Total == 0 && len(walk.nodes) > 0 {
		// Every node reached was a sentinel, as the full walk reports.
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: %w", BlastOnlySentinels(seed.Type))
	}
	return out, nil
}

// BlastCorrelated returns nil when a current full correlation sweep stands
// behind a walk from the asset id (SweepCovers), and a *BlastStaleError
// otherwise. Every blast path checks it before trusting what it walked: the
// ClickHouse walk here, and the graph engine's walk and count, whose topology
// is loaded from the same edges.
func (s *Service) BlastCorrelated(ctx context.Context, id string) error {
	first, err := s.repo.AssetFirstSeen(ctx, id)
	if err != nil {
		return fmt.Errorf("BlastCorrelated: %w", err)
	}
	// An unreadable marker is a stale one: nothing then vouches for the edges.
	sweep, err := s.latestSweepCached(ctx)
	if err != nil {
		return fmt.Errorf("BlastCorrelated: %w: %w", &BlastStaleError{Why: StaleMarkerError}, err)
	}
	return SweepCovers(Asset{ID: id, FirstDiscoveredAt: first}, sweep, s.now())
}

// sweepMarkerTTL is how long BlastCorrelated reuses a read of the sweep
// marker. Enrichment asks once per finding; the marker moves once per sweep
// (30 minutes) and goes stale over 48 hours, so a minute-old read decides the
// same, without a sequentially consistent read per finding.
const sweepMarkerTTL = time.Minute

// sweepMarkerCache remembers the last successful marker read. A failed read is
// not remembered: the next caller reads again.
type sweepMarkerCache struct {
	mu    sync.Mutex
	at    time.Time
	sweep Sweep
}

func (s *Service) latestSweepCached(ctx context.Context) (Sweep, error) {
	now := s.now()
	c := &s.sweepMarker
	c.mu.Lock()
	if !c.at.IsZero() && now.Sub(c.at) < sweepMarkerTTL {
		sweep := c.sweep
		c.mu.Unlock()
		return sweep, nil
	}
	c.mu.Unlock()
	sweep, err := s.repo.LatestSweep(ctx, ExposureReachabilityRule)
	if err != nil {
		return Sweep{}, err
	}
	c.mu.Lock()
	c.at, c.sweep = now, sweep
	c.mu.Unlock()
	return sweep, nil
}

func blastNodeIDs(nodes []endpoint) []string {
	ids := make([]string, len(nodes))
	for i, ep := range nodes {
		ids[i] = ep.id
	}
	return ids
}

func (s *Service) walkBlastRadius(ctx context.Context, seedID string, maxDepth int, dir Direction) (blastWalk, error) {
	var result blastWalk
	deleted, err := s.VerifyDeletedAssets(ctx, []string{seedID})
	if err != nil {
		return result, fmt.Errorf("BlastRadius: seed deletion proof: %w", err)
	}
	if deleted[seedID] {
		return result, fmt.Errorf("BlastRadius: seed: %w: %w", ErrNotFound, ErrDeleted)
	}
	if err := s.BlastCorrelated(ctx, seedID); err != nil {
		return result, fmt.Errorf("BlastRadius: %w", err)
	}
	seen := map[string]bool{seedID: true}
	seenEdge := map[string]bool{}
	frontier := []string{seedID}
	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		hopEdges, err := s.hopEdges(ctx, frontier, dir)
		if err != nil {
			return result, fmt.Errorf("BlastRadius: depth %d: %w", depth, err)
		}
		hopEdges, err = s.withoutDeletedEndpoints(ctx, hopEdges)
		if err != nil {
			return result, fmt.Errorf("BlastRadius: deletion proofs: %w", err)
		}
		for _, e := range hopEdges {
			key := e.SrcID + "\x00" + e.DstID + "\x00" + e.EdgeType
			if !seenEdge[key] {
				seenEdge[key] = true
				result.edges = append(result.edges, e)
			}
		}
		var next []string
	endpoints:
		for _, e := range hopEdges {
			for _, to := range farEndpoints(e, frontier, dir, seen) {
				if len(seen) >= maxNodeBudget {
					result.truncated = true
					break endpoints
				}
				seen[to.id] = true
				result.nodes = append(result.nodes, to)
				next = append(next, to.id)
			}
		}
		frontier = next
		if result.truncated {
			break
		}
	}
	return result, nil
}
