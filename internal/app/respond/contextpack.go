package respond

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxPeers / maxPathHops bound the pack so the prompt stays small.
const (
	maxPeers     = 15
	maxPathHops  = 10
	maxRepos     = 10  // max depends_on repos for supply-chain path
	maxWorkloads = 20  // max deploysTo workloads for supply-chain path
	maxRoles     = 5   // max attached IAM roles for identity chain
	advisoryLen  = 400 // max advisory text length injected into prompt
)

// Asset age buckets: brand-new resources and ones that have stopped
// appearing in syncs are both worth the reasoner's attention; the middle is the
// boring steady state. Bucketed, never raw timestamps, so the fingerprint does
// not churn every sweep.
const (
	newAssetAge   = 7 * 24 * time.Hour
	staleAssetAge = 7 * 24 * time.Hour
)

// ContextPack is the connected-graph context the reasoner sees for one finding:
// not just the finding, but its blast radius, the other findings on
// its resource, the privilege paths out of it, and derived exposure — so the
// model can tell a real risk from a finding with no meaningful risk.
type ContextPack struct {
	Finding    finding.Finding
	Blast      BlastSummary
	Peers      []PeerSummary
	Exposure   ExposureFlags
	Provenance Provenance

	// Impact is the action-independent "safe to fix" context: what depends on the
	// resource (would break if it changed), whether it looks unused, and where a
	// fix should be applied. Fed to the reasoner so it can weigh remediation impact,
	// not just attack blast radius.
	Impact ImpactAssessment

	// Factors is the per-source score breakdown. Explains WHY
	// the score is what it is — base severity + blast + KEV floor + EPSS points etc.
	// Nil when the signals row has not been written yet (first enrich cycle).
	// Loaded by Decide before the reasoning fingerprint (FactorsKnown is part of
	// it); the Context read path does not load it.
	Factors []enrich.Factor
	// FactorsKnown is true only when the factors read succeeded. False (read
	// failed, or no reader wired) renders as "unknown" to the reasoner, never
	// as an empty breakdown.
	FactorsKnown bool

	// CVE is populated for findings whose CheckID is a CVE ID. Carries EPSS
	// exploitation probability, KEV status, the fix version (from OSV), and a
	// trimmed advisory summary. Nil for non-CVE findings.
	CVE *CVEContext

	// Identity is the execution-identity chain for workload assets: what IAM role
	// the workload runs as, what roles are attached, and what repos have federated
	// access to that role via OIDC. Nil for non-workload or when graph edges are
	// absent.
	Identity *IdentityLinks

	// SupplyChain is the blast path for supply_chain source findings: which repos
	// include this vulnerable package and which workloads those repos deploy to.
	// Nil for non-supply_chain findings.
	SupplyChain *SupplyChainPath

	// PrivilegeTier is the CIEM privilege tier stamped on an identity
	// resource (metadata privilege_tier), PrivilegeUnknown for an identity
	// with no stated tier, and "" for a resource that is not an identity.
	// Only a stated tier may support "not privileged".
	PrivilegeTier string

	// SeedRuntime is the resource's own run-state fields as its collector
	// recorded them (SeedRuntimeKeys), read off the seed row the pack already
	// holds; nil when no seed row was read. For display only (the finding
	// page's Where summary): not served raw and not part of the decision.
	SeedRuntime map[string]string `json:"-"`
}

// SeedRuntimeKeys are the metadata keys that say whether a workload runs:
// an instance's or container's state, a pod's phase, a controller's replica
// counts, a job's active and succeeded pods, an ECS service's desired count.
var SeedRuntimeKeys = []string{"state", "phase", "replicas", "available_replicas", "desired_scheduled", "active", "succeeded", "desired_count"}

// seedRuntimeOf copies the run-state fields of the seed row.
func seedRuntimeOf(seed asset.Asset) map[string]string {
	out := map[string]string{}
	for _, k := range SeedRuntimeKeys {
		if v, ok := seed.Metadata[k]; ok {
			out[k] = v
		}
	}
	return out
}

// PrivilegeUnknown is the tier of an identity whose permissions were not
// fully read or evaluated.
const PrivilegeUnknown = "unknown"

// privilegeTierOf reads the privilege tier of an identity resource: the seed
// asset's stamp, or unknown when there is none (no stamp, no seed). A resource
// that is not an identity has no tier.
func privilegeTierOf(seed asset.Asset, resourceType string) string {
	typ := seed.Type
	if typ == "" {
		typ = resourceType
	}
	if typ == "" || graphschema.LabelForAssetType(typ) != graphschema.NodeIamRole {
		return ""
	}
	if tier := seed.Metadata["privilege_tier"]; tier != "" {
		return tier
	}
	return PrivilegeUnknown
}

// Provenance is where a resource came from: which connector synced it,
// in which account/region, who owns it, and whether it's freshly appeared or
// going stale. Lets the reasoner weigh "owned prod resource, real risk" against
// "orphaned, no owner, isolated — no meaningful risk". Derived from the seed asset.
type Provenance struct {
	Connector string // prov_connector_type stamped at sync (e.g. "aws")
	AccountID string
	Region    string
	Owner     string // owner/team tag, if any
	// Environment is string(Env.Env): prod, staging, dev or unknown, the value
	// the asset API and alert context serve. It is what the reasoner is shown
	// and what the reason fingerprint (prov:env) hashes.
	Environment string
	// Routed is the owner enrichment resolved for the finding (tag, CODEOWNERS
	// or the declaring repository), the one the finding page shows. Owner is
	// only the resource's own tag, so a resource without one still has an owner
	// when Routed names it.
	Routed    RoutedOwner
	AgeBucket string // "new" | "established" | "stale" | "" (unknown)
	// Env is the classified environment (asset.ClassifyEnvironment) with its
	// evidence, which the safety band decides on.
	Env asset.EnvClassification

	// Supply-chain lineage: the github repo that deploys to
	// this resource, via the deploys_to correlation edge, with the edge's match
	// confidence so the reasoner weighs anything below high as a hint.
	// SourceRepo is empty when no repo is linked AND when several are linked
	// equally (SourceCandidates > 1): no winner is picked among equals.
	SourceRepo       string
	SourceConfidence string
	// SourceReason is why the link was graded below high, when the edge says
	// (asset.WeakLinkReason).
	SourceReason string
	// SourceCandidates is how many repos hold the strongest link: 0 none, 1 the
	// SourceRepo, more than 1 an unresolved tie.
	SourceCandidates int
}

// BlastSummary summarizes the blast-radius walk (counts + types, not raw assets,
// to bound tokens) plus the privilege-escalation edges out of the resource.
type BlastSummary struct {
	Count int
	// Known is false when the walk that produced Count failed (or nothing
	// walked at all) — the same known-ness blastRadiusFor already computes,
	// carried through so a caller can never mistake "unmeasured" for a
	// measured "0 reachable assets". See summarizeBlast.
	Known bool
	// UnmeasuredReason, set only when !Known, says why the radius was not
	// measured when the cause is known: the graph does not walk the seed's
	// type (asset.ErrBlastUnwalkable), or no current correlation sweep stands
	// behind the walk (asset.ErrBlastStale). Empty for a failed walk.
	UnmeasuredReason string
	// LowerBound, set only when Known, says why Count is a floor of the reach
	// (asset.BlastRadius.LowerBound): a small Count is then not "reaches little".
	LowerBound string
	// RiskKnown says the walk's assets had their finding rollup read: false
	// leaves TopReachable empty and every AssetRef.Score at an unread 0.
	RiskKnown    bool
	ByType       map[string]int
	CanAssume    []string   // "src -> dst" can_assume / can_escalate_to edges, capped
	TopReachable []AssetRef // top-5 reachable assets by their worst finding score
	Truncated    bool

	// GraphAssets and GraphEdges are the raw BFS result — populated only when
	// assembled for the finding-detail UI (findingctx). Nil in the reasoning path
	// (where tokens matter more than graph fidelity).
	GraphAssets []AssetRef
	GraphEdges  []EdgeRef
	// The graph lists are bounded: the seed plus the highest-risk assets, and
	// the edges between them. The totals and per-type counts cover the whole
	// walk, so a reader sees what was left out. GraphEdgeCounts is keyed by
	// edge type.
	GraphAssetsTotal     int
	GraphEdgesTotal      int
	GraphEdgeCounts      map[string]int
	GraphAssetsTruncated bool
	GraphEdgesTruncated  bool
}

// EdgeRef is a lightweight directed edge for the blast-radius graph view.
type EdgeRef struct {
	SrcID    string
	DstID    string
	EdgeType string
}

// AssetRef is a lightweight reference to a reachable asset. Score is its worst
// open finding score (the finding rollup), meaningful only when the summary's
// RiskKnown is true; never the stored graph base score.
type AssetRef struct {
	ID    string
	Name  string
	Type  string
	Score uint8
}

// PeerSummary is another finding on the same resource.
// Score and Title let the reasoner rank co-located risk.
type PeerSummary struct {
	Type    string
	CheckID string
	// Severity is the peer's own detection severity, the one its page shows;
	// ScoreBand is the band of its enriched score, a different scale.
	Severity  finding.Severity
	ScoreBand string
	Score     uint8
	Title     string
}

// CVEContext carries CVE-specific intel for findings whose CheckID is a CVE.
// EPSS is the live exploit probability from FIRST.org (in-memory, not stored).
// Fix fields identify the release named by the package advisory.
type CVEContext struct {
	CVEID string
	EPSS  float64
	// EPSSKnown pairs with EPSS: false means no score could be read (no
	// provider wired, catalog not loaded, or the CVE is not in it), and EPSS
	// is then the zero value, which is not a measured 0% probability.
	EPSSKnown    bool
	EPSSBand     string // "critical" / "high" / "moderate" / "low"
	KEV          bool   // CISA Known-Exploited
	FixedPackage string
	FixedVersion string
	Advisory     string // trimmed finding.Description (OSV advisory summary)
}

// FixTarget names the package when the advisory identifies it.
func (c CVEContext) FixTarget() string {
	if c.FixedVersion == "" {
		return ""
	}
	return strings.TrimSpace(c.FixedPackage + " " + c.FixedVersion)
}

// IdentityLinks is the execution-identity chain for a workload: what IAM role it
// runs as (executes_as edge), attached roles (has_role), and repos that have
// federated OIDC access to that execution role.
type IdentityLinks struct {
	ExecutesAsID     string   // ARN/ID of the role this asset executes as
	AttachedRoleIDs  []string // IAM role IDs attached to the asset
	FederatedRepoIDs []string // repo IDs with federated_access to the execution role
}

// WorkloadSummary is a workload that a repo deploys to, derived from deploys_to edges.
type WorkloadSummary struct {
	ID   string
	Type string // from edge DstType
}

// ── Interfaces ────────────────────────────────────────────────────────────────

// Peers lists the other findings on a resource. finding.Service implements it.
type Peers interface {
	List(ctx context.Context, f finding.Filter) ([]finding.Finding, error)
}

// Lineage looks up supply-chain edges pointing at a resource — e.g. the repo
// that deploys_to a workload. asset.Service implements it. Optional:
// a nil seam yields no source-repo provenance.
type Lineage interface {
	EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error)
	// EdgesIntoTypes fetches inbound edges across several edge types in one query —
	// used to size dependents (what relies on this resource) without N round-trips.
	EdgesIntoTypes(ctx context.Context, dstID string, edgeTypes []string) ([]asset.Edge, error)
	// ExposureAssessByID is the resource's exposure tier and, when unknown,
	// why (asset.Service.ExposureAssessByID).
	ExposureAssessByID(ctx context.Context, id string) (string, asset.ExposureUnknown, error)
}

// FactorsReader reads the per-source score breakdown for a finding from the
// signals table. enrich.SignalCHRepo implements it. Optional: nil skips injection.
type FactorsReader interface {
	Factors(ctx context.Context, findingID string) ([]enrich.Factor, error)
}

// EPSSScorer looks up the EPSS exploitation probability for a CVE from the
// in-memory catalog. epss.Cache implements it. Optional: nil skips EPSS injection.
type EPSSScorer interface {
	Score(cve string) (float64, bool)
	// Loaded is false until a catalog has been fetched; before that "no score"
	// means "not asked", so the context reports EPSS unknown.
	Loaded() bool
}

// ── Pack assembly ─────────────────────────────────────────────────────────────

// buildContextPack assembles the graph context for f, reusing the already-walked
// blast radius and one peer-findings read. Degrades gracefully: nil seams or read
// errors yield a finding-only pack rather than failing the decision.
// prefetchedPeers is optional: pass nil to have buildContextPack fetch them itself
// (the Decide path); pass a non-nil slice (even empty) to skip the fetch (the
// Context read path, where peers are fetched concurrently with the blast walk).
// prefetchedPeersKnown is the CALLER's own known-ness bit for prefetchedPeers —
// meaningful only when prefetchedPeers != nil. The caller's own query may have
// failed and been normalized to an empty-but-non-nil slice before reaching
// here (see Service.Context); without this parameter, buildContextPack has no
// way to tell that apart from a genuinely successful empty result, and would
// default to known=true either way — the exact gap a prior fix closed for
// buildContextPack's OWN fetch (the `peersKnown` local below) but left open
// for a caller-prefetched one.
// blastKnown is the caller's own known-ness bit for br (from blastRadiusFor) —
// threaded through so the pack, and everything downstream of it (the LLM
// prompt, the finding-detail UI), can distinguish "0 reachable assets" from
// "the walk failed" instead of only ever seeing br's zero value either way.
func (s *Service) buildContextPack(ctx context.Context, f finding.Finding, br asset.BlastRadius, blastKnown bool, prefetchedPeers []finding.Finding, prefetchedPeersKnown bool) ContextPack {
	pack := ContextPack{Finding: f, Blast: summarizeBlast(br, blastKnown, s.reachRiskFor(ctx, br))}

	// The seed asset (depth 0 of the blast radius) carries the provenance — it's
	// already fetched, so no extra read. Absent (no resource / failed walk) leaves
	// provenance empty, same graceful degrade as the peers path below.
	var seed asset.Asset
	var seedType string
	if len(br.Assets) > 0 {
		seed = br.Assets[0]
		seedType = seed.Type
		pack.Provenance = s.provenanceOf(seed)
		pack.SeedRuntime = seedRuntimeOf(seed)
		if isWorkload(seed.Type) {
			s.addSourceRepo(ctx, f, &pack.Provenance)
		}
	}
	pack.Provenance.Routed = RoutedOwner{Team: f.OwnerTeam, Source: f.OwnerSource, Confidence: f.OwnerConfidence}
	pack.PrivilegeTier = privilegeTierOf(seed, f.ResourceType)

	// ── Peers ──────────────────────────────────────────────────────────────────
	// prefetchedPeers == nil means "fetch now" (Decide path); non-nil means the
	// caller already fetched them concurrently (Context read path).
	//
	// Only a successful, non-full page supports an unqualified negative about
	// matching findings. Positive evidence on a partial page still counts.
	peersKnown := prefetchedPeersKnown
	getPeers := func() []finding.Finding {
		if prefetchedPeers != nil {
			return prefetchedPeers
		}
		peersKnown = s.peers != nil || f.ResourceID == ""
		if s.peers == nil || f.ResourceID == "" {
			return nil
		}
		peers, err := s.peers.List(ctx, finding.Filter{ResourceID: f.ResourceID, Limit: finding.DefaultLimit})
		if err != nil {
			peersKnown = false
			return nil
		}
		return peers
	}
	pack.Exposure.InternetFacing = enrich.ConfirmsResourceExposure(f, f.ResourceID)
	pack.Exposure.PublicRepository = enrich.ConfirmsPublicRepository(f, f.ResourceID)
	// A package purl never carries an exposed_to_internet edge of its own; its
	// exposure is rolled up from the workloads running it, below.
	isPackage := f.Source == "supply_chain" && f.ResourceType == "package"
	if !isPackage {
		pack.Exposure.EdgeTier, pack.Exposure.EdgeKnown, pack.Exposure.EdgeUnknown = s.exposureEdgeTier(ctx, f.ResourceID)
	}
	if pack.Exposure.EdgeTier == asset.PublicAccessConfirmed {
		pack.Exposure.InternetFacing = true
	}
	if peers := getPeers(); len(peers) > 0 {
		if len(peers) >= finding.DefaultLimit {
			peersKnown = false
		}
		// Collect all peers (excluding self), sort by score descending so the
		// highest-risk co-located findings land in the capped slice.
		all := make([]finding.Finding, 0, len(peers))
		for _, p := range peers {
			if p.ID != f.ID && p.ResourceID == f.ResourceID && f.ResourceID != "" && !p.Resolved() {
				all = append(all, p)
			}
		}
		sort.Slice(all, func(i, j int) bool { return all[i].Score > all[j].Score })
		for _, p := range all {
			if len(pack.Peers) < maxPeers {
				pack.Peers = append(pack.Peers, PeerSummary{
					Type:      p.Type,
					CheckID:   p.CheckID,
					Severity:  p.Severity,
					ScoreBand: p.ScoreBand,
					Score:     p.Score,
					Title:     truncate(p.Title, 60),
				})
			}
			switch {
			case enrich.ConfirmsResourceExposure(p, f.ResourceID):
				pack.Exposure.InternetFacing = true
			case enrich.ConfirmsPublicRepository(p, f.ResourceID):
				pack.Exposure.PublicRepository = true
			case p.Type == "ciem_privesc":
				pack.Exposure.PrivescPeer = true
			}
		}
	}
	pack.Exposure.PeersKnown = peersKnown

	// ── Score factors ──────────────────────────────────────────────────────────
	// Factors is loaded by Decide (loadFactors), not here: only the reasoner
	// and its fingerprint use it.

	// ── CVE context (EPSS + KEV + OSV fix version + advisory) ─────────────────
	if strings.HasPrefix(f.CheckID, "CVE-") {
		cve := &CVEContext{
			CVEID:    f.CheckID,
			KEV:      f.KnownExploited,
			Advisory: truncate(f.Description, advisoryLen),
		}
		if (f.Source == "supply_chain" || f.Source == "vm_vuln") && f.Metadata["fixed_version"] != "" {
			cve.FixedVersion = f.Metadata["fixed_version"]
			cve.FixedPackage = f.Metadata["fixed_package"]
		}
		if s.epss != nil && s.epss.Loaded() {
			if score, ok := s.epss.Score(f.CheckID); ok {
				cve.EPSS, cve.EPSSKnown = score, true
				cve.EPSSBand = epssBand(score)
			}
		}
		pack.CVE = cve
	}

	// ── Identity chain (workloads only) ────────────────────────────────────────
	// executes_as and has_role are already in br.Edges (first hop of the blast
	// walk) — no extra CH queries needed. federated_access is inbound (not in
	// the outgoing walk) and still needs a lineage lookup.
	if f.ResourceID != "" && isWorkload(seedType) {
		pack.Identity = s.buildIdentityLinks(ctx, f.ResourceID, br)
	}

	// ── Supply-chain blast path (supply_chain findings only) ───────────────────
	if f.Source == "supply_chain" {
		pack.SupplyChain = s.buildSupplyChainPath(ctx, f.ResourceID)
		if isPackage {
			if enrich.ReachabilityEvidenced(f.MustFixClass, f.MustFixReason) {
				pack.SupplyChain.noteModeledReach()
			}
			pack.SupplyChain.applyExposure(&pack.Exposure)
		}
		pack.Blast.UnmeasuredReason += lineageReachHint(pack.Blast, pack.SupplyChain)
	}

	// ── Impact / safe-to-fix (structural; action folded in later) ──────────────
	// Depends on Provenance.SourceRepo (set above) and the inbound dependent edges.
	deps, depsKnown := s.dependentsOf(ctx, f.ResourceID)
	pack.Impact = assessImpact(pack, seed, deps, depsKnown)

	return pack
}

// dependentsOf returns the inbound edges that mean "something relies on this
// resource" (dns_points_to / executes_as / federated_access), and whether that
// set was actually read. A nil lineage seam, no resource to look up, or a read
// error is NOT "nothing depends on it": known=false keeps the impact
// assessment, the prompt and the safety band from reading it as safe to change.
func (s *Service) dependentsOf(ctx context.Context, resourceID string) (edges []asset.Edge, known bool) {
	if s.lineage == nil || resourceID == "" {
		return nil, false
	}
	edges, err := s.lineage.EdgesIntoTypes(ctx, resourceID, dependentEdgeTypes)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("resource_id", resourceID).
			Msg("respond: dependents read failed — impact reports dependents as unknown")
		return nil, false
	}
	return edges, true
}

// exposureEdgeTier is the resource's internet-exposure tier, decided by
// asset.Service.ExposureAssessByID, the rule the asset exposure tier applies:
// the strongest exposed_to_internet edge, and "none" only when a fresh sweep
// evaluated the resource and drew none. The graph edge is the same evidence
// the reachability correlator and CoVe use, so a service behind an
// internet-facing load balancer is exposed here even with no exposure finding
// on it. An unknown tier is known=false with why (asset.ExposureUnknown); a nil
// lineage seam is a failed read. A resource-less finding has nothing to read
// and is known, like its peers.
func (s *Service) exposureEdgeTier(ctx context.Context, resourceID string) (tier string, known bool, why asset.ExposureUnknown) {
	if resourceID == "" {
		return asset.PublicAccessNone, true, ""
	}
	if s.lineage == nil {
		return "", false, asset.ExposureUnknownReadFailed
	}
	tier, why, err := s.lineage.ExposureAssessByID(ctx, resourceID)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("resource_id", resourceID).
			Msg("respond: exposure read failed — exposure reported as unknown")
	}
	if why != "" {
		return "", false, why
	}
	return tier, true, ""
}

// maxFederatedRepos caps federated repo IDs in the identity chain so the prompt
// doesn't inflate when a shared deployment role is trusted by many repos.
const maxFederatedRepos = 5

// buildIdentityLinks derives the execution-identity chain from the already-fetched
// blast radius edges — no extra CH queries for executes_as/has_role since those
// are first-hop outgoing edges already in br.Edges. federated_access is inbound
// (not in the outgoing walk) and still needs one lineage lookup. Best-effort.
func (s *Service) buildIdentityLinks(ctx context.Context, assetID string, br asset.BlastRadius) *IdentityLinks {
	links := &IdentityLinks{}

	// executes_as and has_role are first-hop outgoing edges from the seed asset —
	// already in br.Edges, so zero extra CH queries needed here.
	var executesAs []asset.Edge
	for _, e := range br.Edges {
		if e.SrcID != assetID {
			continue
		}
		switch e.EdgeType {
		case "executes_as":
			executesAs = append(executesAs, e)
		case "has_role":
			if len(links.AttachedRoleIDs) < maxRoles {
				links.AttachedRoleIDs = append(links.AttachedRoleIDs, e.DstID)
			}
		}
	}
	// A pod can carry both a trust-policy-backed identity and an annotation the
	// cloud side refuses: the best-backed one is the identity it runs as.
	best, _ := asset.StrongestEdge(executesAs, func(e asset.Edge) string { return e.DstID })
	links.ExecutesAsID = best.DstID

	// Federated repos: inbound to the execution role, not in the outgoing blast.
	if links.ExecutesAsID != "" && s.lineage != nil {
		if fedEdges, err := s.lineage.EdgesInto(ctx, links.ExecutesAsID, "federated_access"); err == nil {
			for i, e := range fedEdges {
				if i >= maxFederatedRepos {
					break
				}
				links.FederatedRepoIDs = append(links.FederatedRepoIDs, e.SrcID)
			}
		}
	}

	if links.ExecutesAsID == "" && len(links.AttachedRoleIDs) == 0 {
		return nil
	}
	return links
}

// RoutedOwner is the finding's resolved owner with where it came from and how
// sure the resolver was. Source "none" means resolution ran and found nobody;
// an empty Source means it has not run.
type RoutedOwner struct {
	Team       string
	Source     string
	Confidence string
}

// ownerTag is the raw owner label, read through the shared tag tier of owner
// resolution (asset.TagOwner) so the reasoner and the finding's routed owner
// consult the same keys. Raw, not normalised: the value feeds the reason
// fingerprint, which must not churn.
func ownerTag(seed asset.Asset, keys []string) string {
	v, _ := asset.TagOwner(seed, keys)
	return v
}

// provenanceOf derives the seed asset's origin. Connector comes from the
// prov_connector_type metadata stamped at sync; the owner is the owner tag;
// the environment is the shared classifier's; age is bucketed against the
// service clock.
func (s *Service) provenanceOf(seed asset.Asset) Provenance {
	env := asset.ClassifyEnvironment(seed)
	return Provenance{
		Connector:   seed.Metadata["prov_connector_type"],
		AccountID:   seed.AccountID,
		Region:      seed.Region,
		Owner:       ownerTag(seed, s.ownerTagKeys),
		Environment: string(env.Env),
		AgeBucket:   ageBucket(s.now(), seed),
		Env:         env,
	}
}

// isWorkload reports whether an asset type is a compute workload — k8s workloads,
// Lambda functions, GCE instances, and ECS tasks all get ExecutesAs correlation
// edges and are worth an identity-chain lookup.
func isWorkload(assetType string) bool {
	switch assetType {
	case "k8s_pod", "k8s_deployment", "lambda_function", "gce_instance", "ecs_task":
		return true
	}
	return false
}

// addSourceRepo fills in the supply-chain source (the repo that deploys to this
// resource) from the deploys_to lineage edges: the strongest link by confidence,
// or no repo at all when several are linked equally. Best-effort: a nil seam or
// read error leaves the source empty.
func (s *Service) addSourceRepo(ctx context.Context, f finding.Finding, p *Provenance) {
	if s.lineage == nil || f.ResourceID == "" {
		return
	}
	edges, err := s.lineage.EdgesInto(ctx, f.ResourceID, "deploys_to")
	if err != nil {
		return
	}
	best, candidates := asset.StrongestEdge(edges, deployingRepo)
	if candidates == 0 {
		return
	}
	p.SourceCandidates = candidates
	p.SourceConfidence = best.Properties["confidence"]
	p.SourceReason = asset.WeakLinkReason(best)
	if candidates == 1 {
		p.SourceRepo = best.SrcID
	}
}

func deployingRepo(e asset.Edge) string { return e.SrcID }

// ageBucket classifies a resource by its lifecycle timestamps. Stale (we've
// stopped seeing it) takes priority over new, since a vanishing resource is the
// more notable signal.
//
// Reads FirstDiscoveredAt, not DiscoveredAt: DiscoveredAt is re-stamped to
// `now` by every collector on every sweep, so it cannot be used to tell an
// established resource from a newly-discovered one. Falls back to
// DiscoveredAt only when FirstDiscoveredAt is unset (e.g. a caller that built
// an Asset by hand).
func ageBucket(now time.Time, a asset.Asset) string {
	discovered := a.FirstDiscoveredAt
	if discovered.IsZero() {
		discovered = a.DiscoveredAt
	}
	if discovered.IsZero() {
		return ""
	}
	if !a.LastSeen.IsZero() && now.Sub(a.LastSeen) > staleAssetAge {
		return "stale"
	}
	if now.Sub(discovered) < newAssetAge {
		return "new"
	}
	return "established"
}

// fingerprintExtra returns the pack-derived inputs that must drive re-reasoning
// when they change: exposure flags, the sorted peer signature, and the
// privilege-path signature. Folded into the change fingerprint.
func (p ContextPack) fingerprintExtra() []string {
	extra, sweep := p.fingerprintParts()
	extra = append(extra, sweep...)
	sort.Strings(extra)
	return extra
}

// fingerprintParts splits fingerprintExtra into the parts a correlation
// outage alone can change (the blast walk's truncation and known-ness, the
// assume edges and the identity it reached, and an exposure tier unknown only
// for want of a fresh sweep, asset.ExposureUnknownNoSweep) and the rest, so a decision can
// tell an outage alone (reasoncache.ContextFingerprint) from a change in the
// finding's context.
func (p ContextPack) fingerprintParts() (extra, sweep []string) {
	extra = []string{
		fmt.Sprintf("exp:internet=%t", p.Exposure.InternetFacing),
		fmt.Sprintf("exp:priv=%t", p.Exposure.PrivescPeer),
	}
	sweep = []string{fmt.Sprintf("blast:truncated=%t", p.Blast.Truncated)}
	if p.PrivilegeTier != "" {
		// Identities only: every other finding's fingerprint must not move.
		extra = append(extra, "priv:tier="+p.PrivilegeTier)
	}
	if p.Exposure.PublicRepository {
		// Only when set: the prompt shows it only then, and every other
		// finding's fingerprint must not move.
		extra = append(extra, "exp:public_repo=true")
	}
	if p.CVE != nil {
		extra = append(extra, "cve:fix:v1:package="+p.CVE.FixedPackage, "cve:fix:v1:version="+p.CVE.FixedVersion)
	}
	// An unmeasured blast walk, peer set, or score breakdown is a different
	// context from a measured empty one: a plan reasoned while any was unknown
	// must not be reused once it is measured (and vice versa). Only the unknown state adds
	// a part, so the fingerprint of a fully measured pack is unchanged.
	if !p.Blast.Known {
		sweep = append(sweep, "blast:unknown")
	}
	if p.Blast.LowerBound != "" {
		// Only when set, as the prompt shows it only then. It is a part of the
		// blast walk, like its membership.
		sweep = append(sweep, "blast:lower_bound")
	}
	if !p.Exposure.PeersKnown {
		extra = append(extra, "peers:unknown")
	}
	edgeKnown, why := p.Exposure.EdgeKnown, p.Exposure.EdgeUnknown
	if sc := p.SupplyChain; sc != nil && sc.exposureApplied {
		edgeKnown, why = sc.fingerprintExposureKnown, ""
	}
	if !edgeKnown && why == asset.ExposureUnknownNoSweep {
		sweep = append(sweep, "exp:edge:unknown")
	} else if !edgeKnown && why == asset.ExposureUnknownRewritten {
		// A known asset collected again since the sweep's view: unknown until
		// the next sweep evaluates it, after every collection. Filed as
		// context it would re-reason on every collection; the next sweep's
		// edges are what can change the answer.
	} else if !edgeKnown {
		extra = append(extra, "exp:edge:unknown")
	} else if p.Exposure.EdgeTier == asset.PublicAccessPossible {
		extra = append(extra, "exp:edge:possible")
	} else if p.Exposure.EdgeTier == ExposureModeledPath {
		extra = append(extra, "exp:edge:reachable")
	}
	if !p.FactorsKnown {
		extra = append(extra, "factors:unknown")
	}
	for _, peer := range p.Peers {
		extra = append(extra, "peer:"+peer.Type+":"+peer.CheckID+":"+peer.ScoreBand)
	}
	sweep = append(sweep, p.Blast.CanAssume...)
	// Provenance: a change in who owns it, its environment, or its lifecycle
	// stage is a real reason to re-reason; the bucketed age keeps it from
	// churning on every sweep.
	extra = append(extra,
		"prov:connector="+p.Provenance.Connector,
		"prov:owner="+p.Provenance.Owner,
		"prov:env="+p.Provenance.Environment,
		"prov:age="+p.Provenance.AgeBucket,
		"prov:repo="+p.Provenance.SourceRepo,
	)
	// Impact change (new/removed dependents, a resource going unused, a fix moving
	// from repo to console) is a real reason to re-reason: it can flip the plan
	// from "safe to remediate" to "verify first".
	extra = append(extra,
		impactDepsFingerprint(p.Impact),
		fmt.Sprintf("impact:unused=%t", p.Impact.Unused),
		"impact:fix="+p.Impact.FixLocation.Kind+":"+p.Impact.FixLocation.Repo,
	)
	// Identity chain change must re-reason (different execution principal = different blast shape).
	if p.Identity != nil {
		sweep = append(sweep, "identity:executes_as="+p.Identity.ExecutesAsID)
	}
	if sc := p.SupplyChain; sc != nil {
		extra = append(extra, sc.fingerprintParts()...)
	}
	return extra, sweep
}

// epssBand maps a raw EPSS probability to a human-readable band.
func epssBand(p float64) string {
	switch {
	case p >= 0.5:
		return "critical"
	case p >= 0.1:
		return "high"
	case p >= 0.01:
		return "moderate"
	default:
		return "low"
	}
}

// truncate shortens s to at most n runes (cutting at a space boundary if possible).
// Operates on runes, not bytes, so multi-byte UTF-8 sequences are never split.
func truncate(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	cut := string(runes[:n])
	if i := strings.LastIndexByte(cut, ' '); i > n/2 {
		cut = cut[:i]
	}
	return cut + "…"
}
