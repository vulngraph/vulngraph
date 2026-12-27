package graphstore

import (
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// maxReachDepth bounds the attacker-movement BFS. A resource reachable only via a
// longer chain is genuinely lower-urgency, so the cap is a correctness choice as
// much as a performance one (keeps the whole pass O(V+E) over the critical edges).
// Declared in graphschema (declare once, derive everywhere) so a display label
// elsewhere can derive its text from the same number — see graphschema.MaxReachDepth.
const maxReachDepth = graphschema.MaxReachDepth

// NewNodeSignals returns a NodeSignals with reachability defaulted to
// ReachUnknown rather than the Go zero value 0 (which means "directly
// internet-exposed"). Every construction site outside the authoritative reach
// overlay must use this — a plain NodeSignals{} literal would silently claim
// 0-hop internet exposure. Only prewarmSignalCache sets a real hop count.
func NewNodeSignals() NodeSignals {
	return NodeSignals{InternetHops: ReachUnknown}
}

// The graph engine INT32 projections may arrive as native signed integers. Only those
// types are observations. In particular NULL and a missing column are unknown.
func clampInternetHops(v any) explore.ReachDistance {
	switch h := v.(type) {
	case int:
		return explore.NewReachDistance(int64(h))
	case int32:
		return explore.NewReachDistance(int64(h))
	case int64:
		return explore.NewReachDistance(h)
	default:
		return explore.ReachDistance{}
	}
}

// IdentityZeroHop returns the number of exposed_to_internet edges dropped in the
// last build because their source was an identity (INV-1): an identity can never
// be a direct internet node. Must stay 0 in steady state; wired to an obs gauge
// that alarms on nonzero.
func (s *Service) IdentityZeroHop() int64 { return s.identityZeroHop.Load() }

// ReachabilityStats reports, over the pre-warmed node-signal cache, how many
// resources carry a concrete internet-reach distance (hops 0..maxReachHops)
// versus the total cached. Feeds the reachability_rate obs gauge — a spike
// toward 1.0 is the leading symptom of every resource being misclassified as
// internet-reachable. Lock-free: a single pass over the in-memory sync.Map.
func (s *Service) ReachabilityStats() (reachable, total int64) {
	s.nodeSignalsCache.Range(func(_, v any) bool {
		ns, ok := v.(NodeSignals)
		if !ok {
			return true
		}
		total++
		if ns.InternetHops >= 0 && ns.InternetHops <= maxReachHops {
			reachable++
		}
		return true
	})
	return reachable, total
}

// reachEdgeTypes are the directed attacker-movement edges an attacker traverses
// AFTER compromising an internet-exposed node — each points src→dst in the
// direction of progress (a workload executes_as a role; a role can_assume another;
// an asset accesses_secret). The k8s exposure chain joins this set the same way:
// internet→ingress(0)→service(1, via routes_to)→pod(2, via targets).
//
// Deliberately EXCLUDED:
//   - federated_access: an IdP/human→role edge, reachable via the federated
//     identity, not from the raw internet — excluding it keeps an SSO-only admin
//     role correctly "not internet-reachable".
//   - sg_allows_from: SG→SG, wrong granularity/direction for asset-level movement.
//   - topology edges (in_subnet/runs_in/dns_points_to): adjacency, not movement.
var reachEdgeTypes = graphschema.ReachEdgeTypes()

// inheritEdgeTypes are containment edges (pod→container→image→package) across
// which reachability is INHERITED at the same hop count instead of costing a hop.
// See graphschema.InheritEdgeTypes for why containment is neither movement nor
// plain adjacency — without it, image CVEs on an internet-reachable pod get no
// hop count at all and sit unclassified in must_fix.
var inheritEdgeTypes = graphschema.InheritEdgeTypes()

// inheritReverseEdgeTypes are containment edges recorded in the causal rather
// than the containment direction (repo -[deploys_to]→ workload), so the SOURCE
// inherits the destination's hop count. Same closure, edge read backwards.
var inheritReverseEdgeTypes = graphschema.InheritReverseEdgeTypes()

// reachRels are the rel tables the reach BFS depends on — losing rows from one of
// these at load time invalidates the reach signal (see copyStats.reachRelsDropped).
var reachRels = graphschema.ReachRels()

// possibleSeedDepth is the BFS distance a `possible`-tier exposure seed enters
// at, versus 0 for a `confirmed` one.
//
// Confirmed means the collector observed an unauthenticated path; possible means
// the configuration permits or fails to prevent exposure, with one unverified
// control standing in the way. That one control is exactly one hop of attacker
// work, so the tier is expressed as distance rather than as a separate signal
// channel — NodeSignals.InternetHops is a 4-state int both the must-fix
// classifier and the reachability scorer already understand, so a possible-tier
// entry scores at the 1-hop weight instead of the direct one, with no new field
// or SchemaVersion bump.
//
// It is still reachable (hops <= maxReachDepth): the contained gate in
// enrich.classifyMustFix stops firing on these resources, so a privesc finding
// is judged on its merits instead of being demoted for an internet path the
// graph had refused to draw.
const possibleSeedDepth = 1

// beyondReach is the stored distance of a node reached only past the measured
// scale (a possible seed's maxReachDepth-th move): reachable, but how far is
// not measured, so it is served as ReachUnknown rather than ReachNone.
const beyondReach = maxReachDepth + 1

// seedDepthFor returns the BFS start depth for an exposed_to_internet edge.
// An edge with no tier property is possible, like any unproven exposure.
func seedDepthFor(e asset.Edge) int {
	switch asset.ExposureEdgeTier(e.Properties) {
	case asset.PublicAccessConfirmed:
		return 0
	case asset.PublicAccessNone:
		return -1
	default:
		return possibleSeedDepth
	}
}

// reachOverlay is the pair of edge-derived facts every node row needs: the
// CONFIRMED-tier exposure set and the attacker-movement hop count. Both are pure
// functions of the edge slice, and one sweep needs them in three places — the load
// digest's node walk, the loader's node walk, and the post-swap signal-cache
// prewarm.
//
// Computed once and shared rather than re-derived at each site: besides avoiding
// three redundant passes over the full edge slice, it removes the risk of the
// three sites disagreeing — node_rows.go documents that `exposed[id]` and
// `hops[id] == 0` are deliberately NOT the same predicate, and an independently
// re-derived pair drifting apart is a real defect class.
type reachOverlay struct {
	exposed map[string]bool
	hops    map[string]int
	// runsAs maps each internet-reachable workload to the identities it executes
	// as — the cross-node join toxic_combo needs (toxic_combo.go).
	runsAs map[string][]string
	// identityDropped is the INV-1 count: exposed_to_internet edges whose source is
	// an identity, which can never be a 0-hop seed. Feeds the identity_zero_hop gauge.
	identityDropped int
	// claimed are the assets whose own metadata claims an exposure the edge set
	// does not draw (asset.ExposureClaimed). Not reaching one is no measurement:
	// asset.Service.ExposureTier calls its exposure unknown, so reach does too.
	claimed map[string]bool
	// uncorrelated are the assets first seen after the inventory view of the
	// sweep behind the seeds (asset.FirstSeenAfterView): no sweep has drawn
	// their edges yet, so not reaching one is no measurement either, the
	// answer asset.SweepCovers gives for the same asset's blast walk.
	uncorrelated map[string]bool
	// behindUnread are the assets a reached load balancer may forward to
	// through a target group whose registrations were not read
	// (reach_targets.go): not reaching one is no measurement either.
	behindUnread map[string]bool
	// eksTrustUnread are the IAM roles an EKS cluster's pods may enter whose
	// ServiceAccounts no Kubernetes connector read (reach_federated.go): not
	// reaching one is no measurement either.
	eksTrustUnread map[string]bool
	// unconfirmedReach are the assets a reached node leads to only over an
	// unconfirmed edge (graphschema.EdgeUnconfirmed), which internetHops does
	// not follow: an image only an earlier deployment of a reached ECS service
	// linked is neither reached nor not reached.
	unconfirmedReach map[string]bool
	// inheritedUnknown are the contents (over Inherit and InheritReverse
	// edges) of a node whose reach is not measured, with that node's reason:
	// the closure copies only measured hop counts, so without it an image or a
	// credential inside an unknown workload read measured unreachable.
	inheritedUnknown map[string]string
	// targetGates are the build's blast target gates (asset.TargetGates over
	// the load before filterEngineAssets). Not reach, but a fact of the same
	// build the load digest must see: a gate can change with no node row or
	// loaded edge changing (a listener read for the first time).
	targetGates map[string]asset.TargetGate
}

// newReachOverlay derives the overlay from the edge slice. This is the ONLY place
// internetHops and exposedSeedSet are called from production code —
// TestReachOverlayIsDerivedInOnePlace pins that, because a fourth caller is a fourth
// full pass over the edge slice and a fourth chance for the two predicates to drift.
//
// view is the inventory view of the exposure sweep behind the edges
// (asset.EdgeSyncResult.ExposureView); a zero view holds no asset.
func newReachOverlay(assets []asset.Asset, edges []asset.Edge, view time.Time) reachOverlay {
	hops, dropped := internetHops(edges)
	claimed, uncorrelated := map[string]bool{}, map[string]bool{}
	for i := range assets {
		if asset.ExposureClaimed(assets[i]) {
			claimed[assets[i].ID] = true
		}
		if asset.FirstSeenAfterView(assets[i], view) {
			uncorrelated[assets[i].ID] = true
		}
	}
	o := reachOverlay{exposed: exposedSeedSet(edges), hops: hops, runsAs: runsAsIdentities(edges, hops),
		identityDropped: dropped, claimed: claimed, uncorrelated: uncorrelated,
		behindUnread: behindUnreadTargets(assets, hops), eksTrustUnread: eksTrustUnread(assets, edges, view),
		unconfirmedReach: unconfirmedReach(edges, hops)}
	o.inheritedUnknown = inheritedUnmeasured(edges, hops, o.ownUnmeasuredWhy)
	return o
}

// unconfirmedReach is each far end of an unconfirmed edge whose near end is
// reached: whether reach continues over the edge is unknown.
func unconfirmedReach(edges []asset.Edge, hops map[string]int) map[string]bool {
	out := map[string]bool{}
	for i := range edges {
		e := &edges[i]
		if !graphschema.EdgeUnconfirmed(e.Properties) {
			continue
		}
		if _, reached := hops[e.SrcID]; reached {
			out[e.DstID] = true
		}
		if inheritReverseEdgeTypes[e.EdgeType] {
			if _, reached := hops[e.DstID]; reached {
				out[e.SrcID] = true
			}
		}
	}
	return out
}

// signalsFor overlays the topology-derived fields onto a resource's finding-derived
// signals. notReached is ReachNone when the edge fetch was complete and ReachUnknown
// when it was not (fail open — see streamNodeRows). A node whose own metadata
// claims an exposure no edge draws is unknown either way, and so is one first
// seen after the sweep's view, one a reached load balancer may forward to
// through an unread target group, and a role pods of an unread EKS cluster
// may enter. rollup is the whole finding
// rollup s came from: toxic_combo reads the privesc count of the identities the
// node executes as, not its own.
func (o reachOverlay) signalsFor(id string, s NodeSignals, rollup map[string]NodeSignals, notReached int) NodeSignals {
	s.Exposed = o.exposed[id]
	s.ToxicCombo = o.toxicCombo(id, rollup)
	s.ReachUnknownReason = ""
	if h, ok := o.hops[id]; ok {
		s.InternetHops = h
		if h == beyondReach {
			s.InternetHops, s.ReachUnknownReason = ReachUnknown, reachWhyBeyondDepth
		}
	} else if why := o.unmeasuredWhy(id); why != "" {
		s.InternetHops, s.ReachUnknownReason = ReachUnknown, why
	} else {
		s.InternetHops = notReached
		if notReached == ReachUnknown {
			s.ReachUnknownReason = reachWhyEdgesIncomplete
		}
	}
	return s
}

// Why a node's internet reach is not measured (NodeSignals.ReachUnknownReason).
// Each reads after "internet reach not measured: ".
const (
	reachWhyClaimed         = "its own metadata claims an internet exposure no exposure edge draws"
	reachWhyUncorrelated    = "it was first seen after the last correlation sweep, which has not drawn its edges yet"
	reachWhyBehindUnread    = "a reachable load balancer may forward to it through a target group, or Classic Load Balancer registrations, whose targets were not read or did not resolve to an inventoried instance"
	reachWhyEKSTrustUnread  = "pods of an EKS cluster no Kubernetes connector reads can assume it"
	reachWhyUnconfirmed     = "a reachable workload is linked to it only by an edge its latest sweep did not re-read (an earlier deployment's image, or its unresolved container's)"
	reachWhyBeyondDepth     = "it is reached only past the depth the graph measures"
	reachWhyEdgesIncomplete = "the graph's edge read was incomplete this rebuild"
	reachWhySweepStale      = "the correlation sweep behind the graph is stale"
	reachWhyNotLoaded       = "it is not loaded into the graph"
)

// unmeasuredWhy says why not reaching id is no measurement, or "" when it is
// one: its own reason, or the reason of a node it is contained in
// (inheritedUnmeasured).
func (o reachOverlay) unmeasuredWhy(id string) string {
	if why := o.ownUnmeasuredWhy(id); why != "" {
		return why
	}
	return o.inheritedUnknown[id]
}

// ownUnmeasuredWhy is unmeasuredWhy from id's own evidence alone.
func (o reachOverlay) ownUnmeasuredWhy(id string) string {
	switch {
	case o.claimed[id]:
		return reachWhyClaimed
	case o.uncorrelated[id]:
		return reachWhyUncorrelated
	case o.behindUnread[id]:
		return reachWhyBehindUnread
	case o.eksTrustUnread[id]:
		return reachWhyEKSTrustUnread
	case o.unconfirmedReach[id]:
		return reachWhyUnconfirmed
	}
	return ""
}

// internetHops computes, for every node reachable from an internet-exposed seed,
// the shortest attacker-movement distance to it (0 = directly exposed, 1..N =
// transitively reachable). Nodes not in the returned map are not reachable within
// maxReachDepth. Pure and cheap: a bounded multi-source BFS over the in-memory
// edge slice, mirroring how `exposed` is derived in buildNodeRows.
//
// The second return is the count of exposed_to_internet edges dropped because
// their source is an identity (INV-1): a principal is never itself a node on the
// internet, so it can never be a 0-hop seed. Dropping it means such an identity
// is scored via its real transitive reach instead of a false direct exposure; the
// count feeds the identity_zero_hop obs gauge, which must stay 0.
func internetHops(edges []asset.Edge) (map[string]int, int) {
	// Forward adjacency over attacker-movement edges only.
	adj := make(map[string][]string)
	inheritAdj := make(map[string][]string)
	seedDepth := make(map[string]int)
	identitySeedsDropped := 0
	for _, e := range edges {
		if graphschema.EdgeUnconfirmed(e.Properties) {
			continue // neither running nor stopped: unconfirmedReach says so
		}
		switch {
		case e.EdgeType == "exposed_to_internet":
			if graphschema.IsIdentityType(e.SrcType) {
				identitySeedsDropped++ // INV-1: an identity is never an internet seed
				continue
			}
			if e.SrcID == "" || e.SrcID == InternetNodeID {
				continue
			}
			// The exposed asset is the entry point. Its distance is graded by the
			// tier the collector could prove: see possibleSeedDepth.
			d := seedDepthFor(e)
			if d < 0 {
				continue
			}
			if cur, ok := seedDepth[e.SrcID]; !ok || d < cur {
				seedDepth[e.SrcID] = d
			}
		case reachEdgeTypes[e.EdgeType]:
			adj[e.SrcID] = append(adj[e.SrcID], e.DstID)
		case inheritEdgeTypes[e.EdgeType]:
			inheritAdj[e.SrcID] = append(inheritAdj[e.SrcID], e.DstID)
		case inheritReverseEdgeTypes[e.EdgeType]:
			// Same containment closure, edge read backwards: the workload contains
			// the repo's code even though the producer emits repo → workload.
			inheritAdj[e.DstID] = append(inheritAdj[e.DstID], e.SrcID)
		}
	}

	// Each tier is walked for maxReachDepth moves of its own and enters at its
	// own distance. A chain maxReachDepth moves long behind a possible seed
	// therefore ends past the scale (possibleSeedDepth + maxReachDepth): it is
	// reached but not measured, stored as beyondReach and served as
	// ReachUnknown. Dropping it would read as "definitively not reachable" for
	// a path that exists.
	hops := make(map[string]int)
	seedsAt := make(map[int][]string, 2)
	for id, d := range seedDepth {
		seedsAt[d] = append(seedsAt[d], id)
	}
	for base, seeds := range seedsAt {
		sort.Strings(seeds)
		dist := make(map[string]int, len(seeds))
		frontier := seeds
		for _, id := range seeds {
			dist[id] = 0
		}
		for moves := 1; moves <= maxReachDepth && len(frontier) > 0; moves++ {
			var next []string
			for _, id := range frontier {
				for _, dst := range adj[id] {
					if _, seen := dist[dst]; dst == "" || seen {
						continue
					}
					dist[dst] = moves
					next = append(next, dst)
				}
			}
			frontier = next
		}
		for id, moves := range dist {
			if cur, ok := hops[id]; !ok || min(base+moves, beyondReach) < cur {
				hops[id] = min(base+moves, beyondReach)
			}
		}
	}

	// Containment closure: everything inside a reached node is reachable AT that
	// node's distance. Runs to a fixpoint over inheritAdj rather than for a fixed
	// number of levels, so pod→container→image→package works without hard-coding
	// the chain's length.
	//
	// Relaxes to the MINIMUM rather than keeping the first value written: a shared
	// container image reachable from multiple pods at different distances must
	// take the shortest, or its hop count (and must_fix classification) would
	// depend on nondeterministic traversal order.
	//
	// Terminates because a node is only re-enqueued when its distance strictly
	// decreases, bounded below by zero. Seed order is sorted so the traversal is
	// reproducible.
	inheritFrontier := make([]string, 0, len(hops))
	for id := range hops {
		inheritFrontier = append(inheritFrontier, id)
	}
	sort.Strings(inheritFrontier)
	for len(inheritFrontier) > 0 {
		var next []string
		for _, id := range inheritFrontier {
			for _, dst := range inheritAdj[id] {
				if dst == "" {
					continue
				}
				if cur, seen := hops[dst]; seen && cur <= hops[id] {
					continue // already at least as close
				}
				hops[dst] = hops[id] // inherited, not incremented
				next = append(next, dst)
			}
		}
		inheritFrontier = next
	}
	return hops, identitySeedsDropped
}

// prewarmSignalCache clears the node-signal cache and repopulates it for EVERY
// loaded node, overlaying the authoritative BFS reach so the cache never serves
// the poisoned zero-value InternetHops (see the lastHops field doc in
// service.go). Callers that just rebuilt topology stash the fresh hops AND node
// list via setLastHops first; RefreshSignals (no topology change) reuses the
// stored pair.
//
// A finding-only resource can carry rollup counts without being a loaded
// topology node. Only loaded nodes can be measured as unreachable.
func (s *Service) prewarmSignalCache(sigByResource map[string]NodeSignals) {
	ov, reachDone, nodeIDs := s.lastReach()

	notReached := ReachNone
	if !reachDone {
		notReached = ReachUnknown
	}
	before := s.servedSignals()
	// New values are stored over the old ones and stale keys removed afterwards,
	// so a reader never finds the cache empty for a node it holds.
	fresh := make(map[string]struct{}, len(sigByResource)+len(nodeIDs))
	for _, id := range nodeIDs {
		s.nodeSignalsCache.Store(id, ov.cachedSignals(id, sigByResource[id], sigByResource, notReached, true))
		fresh[id] = struct{}{}
	}
	for id, sig := range sigByResource {
		if _, loaded := fresh[id]; !loaded {
			s.nodeSignalsCache.Store(id, ov.cachedSignals(id, sig, sigByResource, notReached, false))
			fresh[id] = struct{}{}
		}
	}
	s.nodeSignalsCache.Range(func(k, _ any) bool {
		if _, keep := fresh[k.(string)]; !keep {
			s.nodeSignalsCache.Delete(k)
		}
		return true
	})
	s.noteServedChanges(before)
	s.packageSeeds.Store(kevPackageSeeds(sigByResource))
}

// setLastHops stashes the reach overlay AND the full loaded-node-id list from a
// topology build so a later signal-only refresh (which has no edges and no fresh
// asset list) can still overlay correct reach, recompute toxic_combo, and
// pre-warm every loaded node's cache entry — not only the finding-bearing ones.
func (s *Service) setLastHops(ov reachOverlay, reachComplete bool, nodeIDs []string) {
	s.lastHopsMu.Lock()
	s.lastOverlay, s.lastReachDone, s.lastNodeIDs = ov, reachComplete, nodeIDs
	s.lastHopsMu.Unlock()
}

// lastReach returns the stashed overlay, completeness flag, and loaded-node-id
// list under one read lock, so a refresh cannot observe a torn triple.
func (s *Service) lastReach() (reachOverlay, bool, []string) {
	s.lastHopsMu.RLock()
	defer s.lastHopsMu.RUnlock()
	return s.lastOverlay, s.lastReachDone, s.lastNodeIDs
}

// reachClaimUntil is when the exposure sweep that completed at sweptAt leaves
// the edge freshness window (asset.SweepFresh), as unix-nanos; 0 when no
// sweep stood behind the build.
func reachClaimUntil(sweptAt time.Time) int64 {
	if sweptAt.IsZero() {
		return 0
	}
	return sweptAt.Add(graphschema.EdgeFreshnessWindow).UnixNano()
}

// reachClaimed reports whether the sweep behind the served graph is still
// fresh at now. The graph is rebuilt only when a sync runs, and correlation
// that keeps failing triggers none, so a build's "not reached" would
// otherwise outlive the sweep that stood behind it.
func (s *Service) reachClaimed(now time.Time) bool {
	until := s.reachUntil.Load()
	return until != 0 && now.UnixNano() <= until
}

// servedReach is the chokepoint every NodeSignals answer passes: a node the
// build measured as not reached (ReachNone) is unknown once the sweep behind
// that measurement has gone stale, so must-fix never reads it as contained
// and the reachability factor contributes nothing.
func (s *Service) servedReach(sig NodeSignals) NodeSignals {
	if sig.InternetHops == ReachNone && !s.reachClaimed(time.Now()) {
		sig.InternetHops, sig.ReachUnknownReason = ReachUnknown, reachWhySweepStale
	}
	return sig
}

// cachedSignals keeps rollup evidence for resources outside topology without
// treating their absence as proof of safety.
func (o reachOverlay) cachedSignals(id string, sig NodeSignals, rollup map[string]NodeSignals, notReached int, loaded bool) NodeSignals {
	sig = o.signalsFor(id, sig, rollup, notReached)
	if !loaded || strings.HasPrefix(id, "pkg:") {
		sig.InternetHops, sig.ReachUnknownReason = ReachUnknown, reachWhyNotLoaded
	}
	return sig
}
