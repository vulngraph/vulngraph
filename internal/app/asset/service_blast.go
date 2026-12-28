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
	// unconfirmed: the walk left an edge its source's latest sweep did not
	// re-read uncounted (withoutUnconfirmed), so its count is a floor. The
	// account counts, which read no metadata, say so from it.
	unconfirmed bool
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
	// A current row the caller holds (WithCurrentRow) is the seed; only
	// without one is it read.
	seed, held := CurrentRow(ctx, seedID)
	if !held {
		var err error
		if seed, err = s.repo.GetAsset(ctx, seedID); err != nil {
			return BlastRadius{}, fmt.Errorf("BlastRadius: seed: %w", err)
		}
	}
	if maxDepth <= 0 {
		maxDepth = graphschema.BlastDepthFor(seed.Type)
	}
	// The seed row is in hand: the sweep check reads no first-seen time.
	ctx = WithFirstSeen(ctx, seed)
	result := BlastRadius{SeedID: seedID, Assets: []Asset{seed}, MaxDepth: maxDepth}
	if dir == DirAttack {
		if err := BlastUnwalkable(seed.Type, seedID); err != nil {
			return result, fmt.Errorf("BlastRadius: %w", s.clusterBlastUnwalkable(ctx, seed, err))
		}
	}
	walk, err := s.walkBlastRadius(ctx, seedID, maxDepth, dir)
	result.Edges, result.Truncated = walk.edges, walk.truncated
	if err != nil {
		return result, err
	}
	if len(walk.nodes) == 0 {
		// A seed with no modelled edge is still a floor when its own grants
		// or what reaches it are not modelled: zero is not "reaches nothing".
		if result.LowerBound, err = s.blastLowerBound(ctx, dir, seed, result.Assets); err != nil {
			return result, fmt.Errorf("BlastRadius: %w", err)
		}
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
	if result.LowerBound, err = s.blastLowerBound(ctx, dir, seed, result.Assets); err != nil {
		return result, fmt.Errorf("BlastRadius: %w", err)
	}
	// The wildcard secret sentinel stands in for every secret its grant
	// reads, and the count leaves sentinels out: name that grant, first.
	if dir != DirReachedBy && dir != DirIn && ReachesSecretWildcard(result.Edges) {
		result.LowerBound = graphschema.WithSecretWildcard(result.LowerBound)
	}
	return result, nil
}

// blastLowerBoundFor is why a walk in dir from seed counts only a floor, or "".
// Outward, an AWS identity the walk holds has grants no edge models. Inward,
// a cloud resource can be reached through an identity policy grant the graph
// does not model either, so "nothing reaches it" is never measured; a
// reached-by walk says which access of the seed's provider is not modelled.
func blastLowerBoundFor(dir Direction, seed Asset, assets []Asset) string {
	switch dir {
	case DirAttack, DirOut:
		return BlastLowerBoundOf(assets)
	case DirReachedBy:
		return ReachedByLowerBound(seed)
	}
	if out := BlastLowerBoundOf(assets); dir == DirBoth && out != "" {
		return out
	}
	return graphschema.BlastInwardLowerBoundReason(string(seed.Provider))
}

// ReachedByCloudIAMNote is why what reaches a cloud resource is a floor: the
// graph records who reads a secret and who assumes a role, not the other
// grants identity policies hold on it.
const ReachedByCloudIAMNote = "identities whose policies grant access to it (S3, DynamoDB, KMS, invoke and the like) " +
	"are not modelled, only secret reads and role assumption, so more may reach it"

// ReachedByKubernetesNote, ReachedByGitHubNote and ReachedByUnmodelledNote are
// why what reaches a cluster object, a GitHub asset or any other asset is a
// floor: the access that reaches it there is not modelled as edges.
const (
	ReachedByKubernetesNote = "subjects whose RBAC roles grant access to it (get, exec, patch and the like) are not modelled, " +
		"only workload identities and service exposure, so more may reach it"
	ReachedByGitHubNote = "people, teams and tokens with access to the repository or organization are not modelled, " +
		"only app installations, workflow tokens and declared grants, so more may reach it"
	ReachedByUnmodelledNote = "the access that reaches this kind of asset is not modelled as graph edges, so more may reach it"
)

// ReachedByLowerBound is why a reached-by walk from seed counts only a floor
// of what reaches it. No provider's inbound access is modelled in full, so a
// walk that found no one is never "nothing can reach this asset": a bucket
// read "Isolated" while any role granted s3:* on it reaches it without an
// edge, and a repository while every collaborator could push to it.
func ReachedByLowerBound(seed Asset) string {
	switch seed.Provider {
	case ProviderAWS, ProviderGCP, ProviderAzure, ProviderOCI:
		return ReachedByCloudIAMNote
	case ProviderKubernetes:
		return ReachedByKubernetesNote
	case ProviderGitHub:
		return ReachedByGitHubNote
	}
	return ReachedByUnmodelledNote
}

// BlastRadiusAccounts uses the identical traversal and node budget as the full
// walk, but reads only account IDs. Full asset metadata is unnecessary to count
// independent accounts and can be much wider than the graph itself.
func (s *Service) BlastRadiusAccounts(ctx context.Context, seedID string, maxDepth int) (BlastAccountCounts, error) {
	// The seed's type sets its depth and walkability; read only that, not the
	// full row, whose metadata can be far wider than the walk. A current row
	// the caller holds (WithCurrentRow) answers it without a read.
	seed, ok := KnownAccountType(ctx, seedID)
	if !ok {
		seeds, err := s.repo.AccountTypesByIDs(ctx, []string{seedID})
		if err != nil {
			return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: seed: %w", err)
		}
		if seed, ok = seeds[seedID]; !ok {
			return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: seed: %w", ErrNotFound)
		}
	}
	if maxDepth <= 0 {
		maxDepth = graphschema.BlastDepthFor(seed.Type)
	}
	if err := BlastUnwalkable(seed.Type, seedID); err != nil {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: %w", err)
	}
	walk, err := s.walkBlastRadius(ctx, seedID, maxDepth, DirAttack)
	if err != nil {
		return BlastAccountCounts{}, err
	}
	out := BlastAccountCounts{ByAccount: map[string]int{}, Truncated: walk.truncated}
	held := []AccountType{seed}
	heldIDs := []string{seedID}
	if len(walk.nodes) == 0 {
		// Nothing to hydrate, and the seed was found above: a second lookup of
		// the seed alone would only repeat that answer.
		if out.LowerBound, err = s.accountsFloor(ctx, held, heldIDs, walk.unconfirmed); err != nil {
			return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: %w", err)
		}
		return out, nil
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
		held, heldIDs = append(held, AccountType{Type: typ}), append(heldIDs, ep.id)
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
	if out.LowerBound, err = s.accountsFloor(ctx, held, heldIDs, walk.unconfirmed); err != nil {
		return BlastAccountCounts{}, fmt.Errorf("BlastRadiusAccounts: %w", err)
	}
	if ReachesSecretWildcard(walk.edges) {
		out.LowerBound = graphschema.WithSecretWildcard(out.LowerBound)
	}
	return out, nil
}

// accountsFloor is the account counts' floor reason, the one the full walk
// gives (BlastLowerBoundOf, then the target floor): the walk read types
// only, so the GitHub workflows it holds are read whole for the runners that
// decide theirs, and its load balancers and target groups for their target
// gates (the row the caller holds, else one read for them all). The rest of
// the walk is held by id and type, without addresses, so an IP target reads
// unresolved here: a floor, never a false exact count, on the path
// enrichment takes only when the graph engine cannot count. unconfirmed is
// a walk that left an unconfirmed edge uncounted.
func (s *Service) accountsFloor(ctx context.Context, held []AccountType, ids []string, unconfirmed bool) (string, error) {
	assets := make([]Asset, len(held))
	var unread []string
	at := map[string]int{}
	forwards := false
	for i, h := range held {
		assets[i] = Asset{ID: ids[i], Type: h.Type}
		gated := forwardsTraffic(h.Type)
		forwards = forwards || gated
		if h.Type != "github_workflow" && !gated && !graphschema.DeclaresExecRole(h.Type) {
			continue
		}
		if row, ok := CurrentRow(ctx, ids[i]); ok {
			assets[i] = row
			continue
		}
		unread, at[ids[i]] = append(unread, ids[i]), i
	}
	if len(unread) > 0 {
		rows, err := s.repo.ByIDs(ctx, unread)
		if err != nil {
			return "", fmt.Errorf("accountsFloor: %d workflows, balancers, target groups and workloads: %w", len(unread), err)
		}
		for _, r := range rows {
			assets[at[r.ID]] = r
		}
	}
	why := BlastLowerBoundOf(assets)
	if unconfirmed {
		why = blastReasons([]string{why}, true)
	}
	// A workload running as an identity the inventory does not hold is the
	// floor the full walk names too (blastLowerBound), so the account summary
	// enrichment scores from agrees with investigate_resource.
	missingRole, err := s.missingExecRoleFloor(ctx, assets)
	if err != nil {
		return "", fmt.Errorf("accountsFloor: %w", err)
	}
	if why != "" || missingRole != "" {
		return graphschema.BlastLowerBoundJoin(why, missingRole), nil
	}
	if forwards {
		return s.unresolvedTargetFloor(ctx, assets)
	}
	return why, nil
}

// forwardsTraffic reports a type the target floor (TargetGateOf) gates: a
// load balancer or a target group.
func forwardsTraffic(assetType string) bool {
	return assetType == lbTargetGroupType || assetType == "load_balancer"
}

// BlastCorrelated returns nil when a current full correlation sweep stands
// behind a walk from the asset id (SweepCovers), and a *BlastStaleError
// otherwise. Every blast path checks it before trusting what it walked: the
// ClickHouse walk here, and the graph engine's walk and count, whose topology
// is loaded from the same edges. An id with no asset row is ErrNotFound, the
// answer a walk from it gives, never stale: nothing will ever correlate it.
//
// The first-seen time comes from the ctx's memo (WithFirstSeen) when it holds
// one, so a caller holding the asset row reads nothing.
func (s *Service) BlastCorrelated(ctx context.Context, id string) error {
	first, err := s.firstSeen(ctx, id)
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

// CorrelationCurrent reports whether a full correlation sweep completed within
// the edge freshness window (SweepFresh), over the cached marker read
// BlastCorrelated uses. Without one every blast walk is unmeasured, so the
// enrichment change gate hashes it: a finding scored while a sweep was current
// must re-score, and rewrite its stored factors, once none is.
func (s *Service) CorrelationCurrent(ctx context.Context) (bool, error) {
	sweep, err := s.latestSweepCached(ctx)
	if err != nil {
		return false, fmt.Errorf("CorrelationCurrent: %w", err)
	}
	return SweepFresh(sweep, s.now()), nil
}

// LastFullSweepAt is when the latest full correlation sweep completed, zero
// when none has. It reads the marker uncached: the truth-case re-check asks
// whether a sweep finished after this process started (ADR 114).
func (s *Service) LastFullSweepAt(ctx context.Context) (time.Time, error) {
	sweep, err := s.repo.LatestSweep(ctx, ExposureReachabilityRule)
	if err != nil {
		return time.Time{}, fmt.Errorf("LastFullSweepAt: %w", err)
	}
	return sweep.CompletedAt, nil
}

type firstSeenMemoKey struct{}

// firstSeenMemo holds the first-seen times of the assets one unit of work
// already knows, keyed by id.
type firstSeenMemo struct {
	mu   sync.Mutex
	seen map[string]time.Time
	// current holds the account and type of the current rows the caller
	// passed to WithCurrentRow, and rows the rows themselves.
	current map[string]AccountType
	rows    map[string]Asset
}

// WithCurrentRow is WithFirstSeen for a full current row (Get's answer): its
// account and type are remembered too, so a blast walk from it reads neither
// (KnownAccountType), and the row itself, so a full walk from it does not
// read it again (CurrentRow). Only a row read whole may be passed: a
// projection that left the account out would be remembered as accountless.
func WithCurrentRow(ctx context.Context, row Asset) context.Context {
	ctx = WithFirstSeen(ctx, row)
	if row.ID == "" || row.Type == "" {
		return ctx
	}
	m := ctx.Value(firstSeenMemoKey{}).(*firstSeenMemo)
	m.mu.Lock()
	if m.current == nil {
		m.current = map[string]AccountType{}
		m.rows = map[string]Asset{}
	}
	m.current[row.ID] = AccountType{AccountID: row.AccountID, Type: row.Type}
	m.rows[row.ID] = row
	m.mu.Unlock()
	return ctx
}

// CurrentRow returns the current row of id the ctx's memo holds
// (WithCurrentRow).
func CurrentRow(ctx context.Context, id string) (Asset, bool) {
	m, _ := ctx.Value(firstSeenMemoKey{}).(*firstSeenMemo)
	if m == nil {
		return Asset{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.rows[id]
	return a, ok
}

// KnownAccountType returns the account and type of a current row the ctx's
// memo holds (WithCurrentRow).
func KnownAccountType(ctx context.Context, id string) (AccountType, bool) {
	m, _ := ctx.Value(firstSeenMemoKey{}).(*firstSeenMemo)
	if m == nil {
		return AccountType{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.current[id]
	return at, ok
}

// WithFirstSeen returns ctx carrying a memo of first-seen times, filled from
// known (asset rows the caller already holds) and from every read
// BlastCorrelated makes under it. One enrichment, whose scoring and must-fix
// walks share a seed, then reads it at most once, and with the seed in hand
// not at all. A known asset without a first-seen time is not remembered (the
// row in hand may be a projection that left it out), so it is read. A ctx that
// already carries a memo keeps it, with known added.
func WithFirstSeen(ctx context.Context, known ...Asset) context.Context {
	m, ok := ctx.Value(firstSeenMemoKey{}).(*firstSeenMemo)
	if !ok {
		m = &firstSeenMemo{seen: map[string]time.Time{}}
		ctx = context.WithValue(ctx, firstSeenMemoKey{}, m)
	}
	m.mu.Lock()
	for _, a := range known {
		if first := FirstSeen(a); a.ID != "" && !first.IsZero() {
			m.seen[a.ID] = first
		}
	}
	m.mu.Unlock()
	return ctx
}

// firstSeen answers from the ctx's memo, or reads the asset's first-seen time
// and remembers it. A failed or absent read is not remembered.
func (s *Service) firstSeen(ctx context.Context, id string) (time.Time, error) {
	m, _ := ctx.Value(firstSeenMemoKey{}).(*firstSeenMemo)
	if m != nil {
		m.mu.Lock()
		first, ok := m.seen[id]
		m.mu.Unlock()
		if ok {
			return first, nil
		}
	}
	first, err := s.repo.AssetFirstSeen(ctx, id)
	if err != nil {
		return time.Time{}, err
	}
	if m != nil {
		m.mu.Lock()
		m.seen[id] = first
		m.mu.Unlock()
	}
	return first, nil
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

// blastReported reports a walked node the walk counts against its budget:
// anything but a sentinel (the seed is never a walked node).
func blastReported(ep endpoint) bool {
	return !graphschema.IsSentinelNodeType(ep.typ)
}

// hopCandidates is one hop's not-yet-seen endpoints in edge order, each
// typed as its edge names it.
func hopCandidates(hopEdges []Edge, frontier []string, dir Direction, seen map[string]bool) []endpoint {
	var cands []endpoint
	pending := map[string]bool{}
	for _, e := range hopEdges {
		for _, to := range farEndpoints(e, frontier, dir, seen) {
			if !pending[to.id] {
				pending[to.id] = true
				cands = append(cands, to)
			}
		}
	}
	return cands
}

// resolveBlastTypes types each endpoint by its asset row's current type,
// where it has one: an edge producer can stamp an endpoint with a type its
// row contradicts, and the full walk and the account counts classify
// sentinels by the row.
func (s *Service) resolveBlastTypes(ctx context.Context, eps []endpoint) error {
	if len(eps) == 0 {
		return nil
	}
	types, err := s.repo.AccountTypesByIDs(ctx, blastNodeIDs(eps))
	if err != nil {
		return fmt.Errorf("resolve types: %w", err)
	}
	for i, ep := range eps {
		if at, ok := types[ep.id]; ok && at.Type != "" {
			eps[i].typ = at.Type
		}
	}
	return nil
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
	reached := 0 // nodes the walk reports: neither the seed nor a sentinel
	// resolved: the walk's nodes are typed by their asset rows, as the
	// splits classify them (see resolveBlastTypes).
	resolved := false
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
		var skipped bool
		if hopEdges, skipped, err = s.withoutUnconfirmed(ctx, hopEdges); err != nil {
			return result, fmt.Errorf("BlastRadius: depth %d: %w", depth, err)
		}
		result.unconfirmed = result.unconfirmed || skipped
		for _, e := range hopEdges {
			key := e.SrcID + "\x00" + e.DstID + "\x00" + e.EdgeType
			if !seenEdge[key] {
				seenEdge[key] = true
				result.edges = append(result.edges, e)
			}
		}
		cands := hopCandidates(hopEdges, frontier, dir, seen)
		if resolved {
			if err := s.resolveBlastTypes(ctx, cands); err != nil {
				return result, fmt.Errorf("BlastRadius: depth %d: %w", depth, err)
			}
		}
		var next []string
		for i := 0; i < len(cands); i++ {
			// The budget counts what the walk reports, as the engine's does:
			// the seed and a sentinel never use it, so a cut walk reads
			// exactly the budget.
			counted := blastReported(cands[i])
			if counted && reached >= maxNodeBudget && !resolved {
				// About to cut: count what the walk holds by the types the
				// splits classify by, so the cut walk reports exactly the
				// budget. Only a walk that reaches the budget pays this read.
				resolved = true
				if err := s.resolveBlastTypes(ctx, result.nodes); err != nil {
					return result, fmt.Errorf("BlastRadius: %w", err)
				}
				if err := s.resolveBlastTypes(ctx, cands[i:]); err != nil {
					return result, fmt.Errorf("BlastRadius: %w", err)
				}
				reached = 0
				for _, n := range result.nodes {
					if blastReported(n) {
						reached++
					}
				}
				counted = blastReported(cands[i])
			}
			if counted && reached >= maxNodeBudget {
				result.truncated = true
				break
			}
			if counted {
				reached++
			}
			seen[cands[i].id] = true
			result.nodes = append(result.nodes, cands[i])
			// A sentinel is reported but never expanded: every exposed asset
			// shares the internet node, so a walk through it would reach the
			// whole internet-facing estate.
			if !graphschema.IsSentinelNode(cands[i].id, cands[i].typ) {
				next = append(next, cands[i].id)
			}
		}
		frontier = next
		if result.truncated {
			break
		}
	}
	result.edges = edgesWithin(result.edges, seen)
	return result, nil
}

// edgesWithin keeps the edges both of whose endpoints the walk reports. A hop
// cut by the budget fetched edges to nodes it then dropped; served, they drew
// a node per dropped endpoint, so a walk reporting 500 assets drew about twice that.
func edgesWithin(edges []Edge, kept map[string]bool) []Edge {
	out := edges[:0]
	for _, e := range edges {
		if kept[e.SrcID] && kept[e.DstID] {
			out = append(out, e)
		}
	}
	return out
}
