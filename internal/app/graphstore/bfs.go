package graphstore

// bfs.go — weighted BFS risk propagation over the graph.
//
// Runs entirely in memory using the edge slice already loaded by SyncFromSources —
// no graph engine reads during propagation. The adjacency index is built once and
// shared read-only. Fresh builds write final scores during COPY; the in-place
// refresh path applies only changed scores through a single write connection.

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	bfsMaxDepth   = 4
	bfsMaxNodes   = 20
	bfsHopDecay   = 0.7
	bfsBoostScale = 300.0
	bfsMaxBoost   = 30.0
)

// bfsScoreLabels are the graph engine node labels whose `score` column holds
// asset.Asset.RiskScore and which therefore receive risk-score refreshes.
// Fresh COPY uses riskScoreColIdx to identify the same columns.
//
// The membership rule is not "has a score column". It is "the score column is the
// asset risk score", and appendNodeValues (node_rows.go) is the authority:
// Asset/IamRole/K8sWorkload/Subnet all load `int32(a.RiskScore)`, while Package
// loads `int32(sig.MaxScore)` — a different number with different units.
// TestBFSScoreLabelsMatchNodeLoader derives both sides from appendNodeValues so
// this list cannot drift from the loader.
//
// Package is deliberately absent: writing a RiskScore-derived value into a
// column that holds MaxScore would not fix a divergence, it would create one —
// the named queries that read pkg.score are asking for finding severity, not
// asset risk.
var bfsScoreLabels = []string{NodeAsset, NodeIamRole, NodeK8sWorkload, NodeSubnet}

// adjEntry is one end of a directed edge in the adjacency index.
type adjEntry struct {
	neighborID string
	edgeType   string
}

// adjIndex maps every node ID to the neighbours whose risk score contributes to
// ITS boost — computeBFSBoost(X) walks adj[X] and adds each visited neighbour's
// score, so idx[X] → N reads "N's risk raises X".
type adjIndex map[string][]adjEntry

// buildAdjIndex builds a directed adjacency index from the edge slice, with
// each node's neighbours ordered by DESCENDING neighbour risk score (ties broken
// by id). O(edges) space, O(edges·log·max-degree) time; built once before the
// parallel BFS phase.
//
// The ordering is load-bearing, not cosmetic. computeBFSBoost walks at most
// bfsMaxNodes (20) nodes and stops when the budget is spent, so adjacency order
// decides WHICH neighbours contribute to a node's boost. Ordering by descending
// score makes that choice deterministic and keeps the budget on the
// highest-scoring (and therefore most boost-relevant) neighbours, rather than an
// arbitrary subset determined by unstable ClickHouse read order.
//
// Which END an edge is indexed under comes from graphschema.DirectionFor — risk
// should only flow the direction an edge type's semantics support (e.g. not from
// a security group to every host it merely permits ingress from). An
// unrecognised edge type still gets both directions (DirBoth), so a new producer
// over-propagates instead of silently losing a direction.
func buildAdjIndex(edges []asset.Edge, scoreByID map[string]uint8) adjIndex {
	// Edge count can exceed the number of keys by orders of magnitude on hubs
	// and dense graphs. This is only a capacity hint: unseen endpoints still
	// enter the map and participate in traversal.
	idx := make(adjIndex, min(len(edges)*2, len(scoreByID)))
	for _, e := range edges {
		if e.SrcID == e.DstID {
			continue // self-loops don't contribute to neighbour traversal
		}
		switch graphschema.DirectionFor(e.EdgeType) {
		case graphschema.DirForward:
			// Risk flows src→dst, so dst is the node that receives src's score.
			idx[e.DstID] = append(idx[e.DstID], adjEntry{e.SrcID, e.EdgeType})
		case graphschema.DirNone:
			continue
		case graphschema.DirReverse:
			idx[e.SrcID] = append(idx[e.SrcID], adjEntry{e.DstID, e.EdgeType})
		default:
			idx[e.SrcID] = append(idx[e.SrcID], adjEntry{e.DstID, e.EdgeType})
			idx[e.DstID] = append(idx[e.DstID], adjEntry{e.SrcID, e.EdgeType})
		}
	}
	for id := range idx {
		list := idx[id]
		sort.Slice(list, func(i, j int) bool {
			si, sj := scoreByID[list[i].neighborID], scoreByID[list[j].neighborID]
			if si != sj {
				return si > sj // highest-scoring contributor first
			}
			if list[i].neighborID != list[j].neighborID {
				return list[i].neighborID < list[j].neighborID
			}
			// Parallel edges between the same pair: order by type so a repeat build
			// over a reshuffled edge slice produces a byte-identical index.
			return list[i].edgeType < list[j].edgeType
		})
	}
	return idx
}

// scoreUpdate is a pending risk score write collected from the BFS read phase.
type scoreUpdate struct {
	nodeID string
	score  uint8
}

// computeBoostedScores is the pure computation phase of risk propagation: parallel BFS
// over an in-memory adjacency index, returning only the nodes whose score the
// boost RAISED (id → boosted score). No the graph engine I/O. Fresh and snapshot builds
// run it before COPY; refreshScores uses it on the in-place sync path.
//
// A context cancelled before every node's walk was started is an error, not a
// smaller map: a node never walked would keep its base score, which reads as
// less risk than it carries, and nothing downstream could tell the difference.
// A walk that panicked is an error for the same reason.
func computeBoostedScores(ctx context.Context, assets []asset.Asset, edges []asset.Edge) (map[string]uint8, error) {
	boosted := make(map[string]uint8)
	if len(assets) == 0 {
		return boosted, nil
	}

	scoreByID := make(map[string]uint8, len(assets))
	for _, a := range assets {
		scoreByID[a.ID] = a.RiskScore
	}

	// Build adjacency index once; shared read-only across all goroutines.
	adj := buildAdjIndex(edges, scoreByID)

	updates := make(chan scoreUpdate, len(assets))
	var wg sync.WaitGroup
	var panicked, started atomic.Int64
	workers := min(8, len(assets))
	for worker := range workers {
		wg.Add(1)
		var nodeID string // private to this worker, including its panic report
		go func() {
			defer wg.Done()
			// An incomplete worker invalidates the entire result, just as an
			// interrupted walk does. No partial score map may be published.
			defer func() {
				if rec := recover(); rec != nil {
					panicked.Add(1)
					log.FromContext(ctx).Error().Interface("panic", rec).
						Str("node_id", nodeID).Msg("BFS boost panicked")
				}
			}()
			scratch := newBFSScratch()
			for i := worker; i < len(assets); i += workers {
				if ctx.Err() != nil {
					return
				}
				a := assets[i]
				nodeID = a.ID
				started.Add(1)
				boost := scratch.boost(a.ID, scoreByID, adj)
				if boost <= 0 {
					continue
				}
				newScore := uint8(math.Min(100, float64(a.RiskScore)+boost))
				if newScore > a.RiskScore {
					updates <- scoreUpdate{nodeID: a.ID, score: newScore}
				}
			}
		}()
	}

	wg.Wait()
	close(updates)
	if started.Load() < int64(len(assets)) && ctx.Err() != nil {
		return nil, fmt.Errorf("computeBoostedScores: walked %d of %d nodes: %w", started.Load(), len(assets), ctx.Err())
	}
	if n := panicked.Load(); n > 0 {
		return nil, fmt.Errorf("computeBoostedScores: %d of %d node walks panicked", n, len(assets))
	}

	for u := range updates {
		boosted[u.nodeID] = u.score
	}
	return boosted, nil
}

// computeBFSBoost is a pure function — no I/O, no locks, safe to call from
// concurrent goroutines. Traverses adj up to bfsMaxDepth hops from nodeID,
// accumulating propagated risk weighted by edge type and hop decay.
func computeBFSBoost(nodeID string, scoreByID map[string]uint8, adj adjIndex) float64 {
	return newBFSScratch().boost(nodeID, scoreByID, adj)
}

type bfsFrontier struct {
	id          string
	attenuation float64
}

// Each worker owns its scratch space. Reusing it changes neither adjacency
// ordering nor the node/depth budgets that define which scores contribute.
type bfsScratch struct {
	visited map[string]struct{}
	first   [bfsMaxNodes]bfsFrontier
	second  [bfsMaxNodes]bfsFrontier
}

func newBFSScratch() *bfsScratch {
	return &bfsScratch{visited: make(map[string]struct{}, bfsMaxNodes)}
}

func (s *bfsScratch) boost(nodeID string, scoreByID map[string]uint8, adj adjIndex) float64 {
	if nodeID == "" {
		return 0
	}

	var totalPropagated float64
	clear(s.visited)
	s.visited[nodeID] = struct{}{}
	current, next := s.first[:0], s.second[:0]
	current = append(current, bfsFrontier{id: nodeID, attenuation: 1.0})

	for depth := 0; depth < bfsMaxDepth && len(current) > 0 && len(s.visited) < bfsMaxNodes; depth++ {
		next = next[:0]
		for _, f := range current {
			if len(s.visited) >= bfsMaxNodes {
				break
			}
			for _, neighbor := range adj[f.id] {
				if len(s.visited) >= bfsMaxNodes {
					break
				}
				if _, seen := s.visited[neighbor.neighborID]; seen {
					continue
				}
				s.visited[neighbor.neighborID] = struct{}{}

				// Unscored intermediate identities still carry paths to scored nodes.
				hopAttenuation := f.attenuation * edgeWeight(neighbor.edgeType) * bfsHopDecay
				totalPropagated += float64(scoreByID[neighbor.neighborID]) * hopAttenuation

				if len(s.visited) < bfsMaxNodes {
					next = append(next, bfsFrontier{id: neighbor.neighborID, attenuation: hopAttenuation})
				}
			}
		}
		current, next = next, current
	}

	return normaliseBFSBoost(totalPropagated)
}

func normaliseBFSBoost(propagated float64) float64 {
	return math.Min(bfsMaxBoost, math.Max(0, propagated/bfsBoostScale*100))
}

// edgeWeight returns the BFS propagation weight for a snake_case edge_type —
// the value ClickHouse stores and buildAdjIndex indexes. Weights are declared
// in the graphschema registry; TestEdgeWeightCasing pins the snake_case
// contract (a PascalCase mismatch here silently propagates everything at the
// 0.5 default).
func edgeWeight(edgeType string) float64 {
	return graphschema.WeightFor(edgeType)
}
