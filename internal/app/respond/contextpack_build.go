package respond

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ── Pack assembly ─────────────────────────────────────────────────────────────

// buildContextPack assembles the graph context for f, reusing the already-walked
// blast radius and one peer-findings read. Degrades gracefully: nil seams or read
// errors yield a finding-only pack rather than failing the decision.
// prefetchedPeers is optional: pass nil to have buildContextPack fetch them itself
// (the Decide path); pass a non-nil slice (even empty) to skip the fetch.
// prefetchedPeersKnown is the CALLER's own known-ness bit for prefetchedPeers —
// meaningful only when prefetchedPeers != nil. The caller's own query may have
// failed and been normalized to an empty-but-non-nil slice before reaching
// here; without this parameter, buildContextPack has no way to tell that apart
// from a genuinely successful empty result, and would default to known=true
// either way — the exact gap a prior fix closed for buildContextPack's OWN
// fetch but left open for a caller-prefetched one.
// blastKnown is the caller's own known-ness bit for br (from blastRadiusFor) —
// threaded through so the pack, and everything downstream of it (the LLM
// prompt, the finding-detail UI), can distinguish "0 reachable assets" from
// "the walk failed" instead of only ever seeing br's zero value either way.
//
// The reads are independent of one another, so they run at once; the pack is
// then assembled from them in one fixed order (assemblePack).
func (s *Service) buildContextPack(ctx context.Context, f finding.Finding, br asset.BlastRadius, blastKnown bool, prefetchedPeers []finding.Finding, prefetchedPeersKnown bool) ContextPack {
	var (
		in   packInputs
		seed seedInputs
	)
	readAll(ctx,
		bestEffortRead{name: "pack inputs", read: func() { in = s.readPackInputs(ctx, f, prefetchedPeers, prefetchedPeersKnown) },
			unknown: func() { in = unreadPackInputs(f) }},
		// readSeedInputs recovers each of its reads; a panic outside them
		// leaves the walk's reads unread.
		bestEffortRead{name: "seed inputs", read: func() { seed = s.readSeedInputs(ctx, f, br) },
			unknown: func() { seed = seedInputs{} }})
	return s.assemblePack(f, br, blastKnown, in, seed)
}

// packInputs is what a pack reads that does not depend on the blast walk.
type packInputs struct {
	peers      []finding.Finding
	peersKnown bool
	// flagPeers are the resource's CSPM findings, read when peers filled its
	// cap: every exposure flag comes from one, so a host with hundreds of CVE
	// findings still has its flags measured (flagPeersKnown: the read
	// completed below its own cap).
	flagPeers      []finding.Finding
	flagPeersKnown bool
	// edgeTier/edgeKnown/edgeUnknown are the exposure tier (exposureEdgeTier);
	// unread for a package, whose exposure is rolled up from its workloads.
	edgeTier    string
	edgeKnown   bool
	edgeUnknown asset.ExposureUnknown
	// supply is the supply-chain path; nil unless f is a supply_chain finding.
	supply    *SupplyChainPath
	deps      []asset.Edge
	depsKnown bool
	// members is a security group's members' exposure (memberExposure);
	// read after deps, only when groupMembersApply.
	members groupMembers
}

// seedInputs is what a pack reads from the blast walk's result.
type seedInputs struct {
	risk reachRisk
	// provenance is the seed's provenance with its deploying repository; zero
	// when the walk returned no seed.
	provenance Provenance
	identity   *IdentityLinks
}

// isPackageFinding is a package purl finding: it never carries an
// exposed_to_internet edge of its own.
func isPackageFinding(f finding.Finding) bool {
	return f.Source == "supply_chain" && f.ResourceType == "package"
}

// unreadPackInputs is packInputs with every read unknown.
func unreadPackInputs(f finding.Finding) packInputs {
	in := packInputs{edgeUnknown: asset.ExposureUnknownReadFailed}
	if f.Source == "supply_chain" {
		in.supply = unreadSupplyChain(f.ResourceID)
	}
	return in
}

// readPackInputs runs the reads that need only the finding, at once. Each
// read reports its own failure as unknown; a panicking one is unknown too.
func (s *Service) readPackInputs(ctx context.Context, f finding.Finding, prefetchedPeers []finding.Finding, prefetchedPeersKnown bool) packInputs {
	in := packInputs{peers: prefetchedPeers, peersKnown: prefetchedPeersKnown}
	var reads []bestEffortRead
	if prefetchedPeers == nil {
		reads = append(reads, bestEffortRead{name: "peers", read: func() {
			in.peers, in.peersKnown = nil, s.peers != nil || f.ResourceID == ""
			if s.peers == nil || f.ResourceID == "" {
				return
			}
			peers, err := s.peers.List(ctx, finding.Filter{ResourceID: f.ResourceID, Limit: finding.DefaultLimit})
			if err != nil {
				// A failed query must not read the same as "queried, found
				// nothing": carried into ExposureFlags.PeersKnown, then into
				// GroundingFacts.ExposurePeersLookupFailed.
				in.peersKnown = false
				log.FromContext(ctx).Warn().Err(err).Str("resource_id", f.ResourceID).
					Msg("respond: peer findings query failed — context pack reports an unqueried peer set")
				return
			}
			in.peers = peers
			if len(peers) >= finding.DefaultLimit {
				in.flagPeers, in.flagPeersKnown = s.flagPeers(ctx, f.ResourceID)
			}
		}, unknown: func() { in.peers, in.peersKnown, in.flagPeers, in.flagPeersKnown = nil, false, nil, false }})
	}
	if !isPackageFinding(f) {
		reads = append(reads, bestEffortRead{name: "exposure", read: func() {
			in.edgeTier, in.edgeKnown, in.edgeUnknown = s.exposureEdgeTier(ctx, f.ResourceID)
		}, unknown: func() { in.edgeTier, in.edgeKnown, in.edgeUnknown = "", false, asset.ExposureUnknownReadFailed }})
	}
	if f.Source == "supply_chain" {
		reads = append(reads, bestEffortRead{name: "supply chain", read: func() {
			in.supply = s.buildSupplyChainPath(ctx, f.ResourceID)
		}, unknown: func() { in.supply = unreadSupplyChain(f.ResourceID) }})
	}
	reads = append(reads, bestEffortRead{name: "dependents", read: func() {
		in.deps, in.depsKnown = s.dependentsOf(ctx, f.ResourceID)
	}, unknown: func() { in.deps, in.depsKnown = nil, false }})
	readAll(ctx, reads...)
	if groupMembersApply(f, in) {
		// The members are the group's dependents, so this read follows them.
		readAll(ctx, bestEffortRead{name: "group members", read: func() {
			in.members = s.memberExposure(ctx, f.ResourceID, in.deps)
		}, unknown: func() { in.members = groupMembers{} }})
	}
	return in
}

// readSeedInputs runs the reads that need the walk's result, at once.
func (s *Service) readSeedInputs(ctx context.Context, f finding.Finding, br asset.BlastRadius) seedInputs {
	var out seedInputs
	reads := []bestEffortRead{{name: "reach risk", read: func() { out.risk = s.reachRiskFor(ctx, br) },
		unknown: func() { out.risk = reachRisk{} }}}
	if len(br.Assets) > 0 {
		// The seed asset (depth 0 of the blast radius) carries the provenance —
		// it's already fetched; only a workload's deploying repo is read.
		seed := br.Assets[0]
		base := s.provenanceOf(seed)
		out.provenance = base
		if isWorkload(seed.Type) {
			reads = append(reads, bestEffortRead{name: "source repo", read: func() {
				s.addSourceRepo(ctx, f, &out.provenance)
			}, unknown: func() { out.provenance = base }})
		}
		if f.ResourceID != "" && isWorkload(seed.Type) {
			reads = append(reads, bestEffortRead{name: "identity", read: func() {
				out.identity = s.buildIdentityLinks(ctx, f.ResourceID, br)
			}, unknown: func() { out.identity = nil }})
		}
	}
	readAll(ctx, reads...)
	return out
}

// assemblePack builds the pack from what was read. It reads nothing itself.
func (s *Service) assemblePack(f finding.Finding, br asset.BlastRadius, blastKnown bool, in packInputs, sd seedInputs) ContextPack {
	pack := ContextPack{Finding: f, Blast: summarizeBlast(br, blastKnown, sd.risk)}

	// Absent seed (no resource / failed walk) leaves provenance empty, same
	// graceful degrade as the peers path below.
	var seed asset.Asset
	var seedType string
	if len(br.Assets) > 0 {
		seed = br.Assets[0]
		seedType = seed.Type
		pack.Provenance = sd.provenance
		pack.SeedRuntime = seedRuntimeOf(seed)
	}
	pack.Provenance.Routed = RoutedOwner{Team: f.OwnerTeam, Source: f.OwnerSource, Confidence: f.OwnerConfidence}
	pack.Provenance.RoutedEnvironment = routedEnvironment(f.Environment, pack.Provenance.Environment)
	pack.PrivilegeTier = privilegeTierOf(seed, f.ResourceType)

	// ── Peers ──────────────────────────────────────────────────────────────────
	// Only a successful, non-full page supports an unqualified negative about
	// matching findings. Positive evidence on a partial page still counts.
	peersKnown := in.peersKnown
	pack.Exposure.InternetFacing = enrich.ConfirmsResourceExposure(f, f.ResourceID)
	pack.Exposure.PublicRepository = enrich.ConfirmsPublicRepository(f, f.ResourceID)
	// A package purl never carries an exposed_to_internet edge of its own; its
	// exposure is rolled up from the workloads running it, below.
	isPackage := isPackageFinding(f)
	if !isPackage {
		pack.Exposure.EdgeTier, pack.Exposure.EdgeKnown, pack.Exposure.EdgeUnknown = in.edgeTier, in.edgeKnown, in.edgeUnknown
	}
	if pack.Exposure.EdgeTier == asset.PublicAccessConfirmed {
		pack.Exposure.InternetFacing = true
	}
	pack.Exposure.MemberTier, pack.Exposure.MemberExposed, pack.Exposure.MemberComplete = in.members.tier, in.members.exposed, in.members.complete
	if len(in.peers) >= finding.DefaultLimit {
		// The page is cut, so the flags rest on the CSPM read alone.
		peersKnown = peersKnown && in.flagPeersKnown
		for _, p := range in.flagPeers {
			if p.ID != f.ID && !p.Resolved() {
				pack.Exposure.applyPeerFlags(p, f.ResourceID)
			}
		}
	}
	if peers := in.peers; len(peers) > 0 {
		// Collect all peers (excluding self) and keep the highest-risk ones in
		// the capped slice (peerBefore), then list them by score.
		all := make([]finding.Finding, 0, len(peers))
		for _, p := range peers {
			if p.ID != f.ID && p.ResourceID == f.ResourceID && f.ResourceID != "" && !p.Resolved() {
				all = append(all, p)
			}
		}
		sort.Slice(all, func(i, j int) bool { return peerBefore(all[i], all[j]) })
		for _, p := range all {
			if len(pack.Peers) < maxPeers {
				pack.Peers = append(pack.Peers, PeerSummary{
					Type:       p.Type,
					CheckID:    p.CheckID,
					Severity:   p.Severity,
					ScoreBand:  p.ScoreBand,
					Score:      p.Score,
					ScoreKnown: finding.ScoreKnown(p),
					Title:      truncate(p.Title, 60),
				})
			}
			pack.Exposure.applyPeerFlags(p, f.ResourceID)
		}
		sort.SliceStable(pack.Peers, func(i, j int) bool { return pack.Peers[i].Score > pack.Peers[j].Score })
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
	// walk); federated_access is inbound and was read by readSeedInputs.
	if f.ResourceID != "" && isWorkload(seedType) {
		pack.Identity = sd.identity
	}

	// ── Supply-chain blast path (supply_chain findings only) ───────────────────
	if f.Source == "supply_chain" {
		pack.SupplyChain = in.supply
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
	pack.Impact = assessImpact(pack, seed, in.deps, in.depsKnown)

	return pack
}

// applyPeerFlags sets the exposure flag a current peer finding on resourceID
// carries, if any.
func (e *ExposureFlags) applyPeerFlags(p finding.Finding, resourceID string) {
	switch {
	case enrich.ConfirmsResourceExposure(p, resourceID):
		e.InternetFacing = true
	case enrich.ConfirmsPublicRepository(p, resourceID):
		e.PublicRepository = true
	case p.Type == "ciem_privesc" && p.ResourceID == resourceID:
		e.PrivescPeer = true
	}
}

// peerBefore is the order that picks the maxPeers peers a pack carries, on
// fields that carry signal and that a sweep does not change: the higher score
// band, then a threat detection, then any other finding before a package
// advisory (a host's twenty CVEs must not push its GuardDuty detection out),
// then the higher severity, then a known-exploited one, then check id, then
// finding id. The picked peers are fingerprinted (fingerprintParts): ranked
// by raw score, peers tied on it (a package's CVEs often are) were picked in
// the order the store returned them, which is not stable, and a score that
// drifts within its band reorders them across the cut, so the fingerprint
// cycled through a few values and the finding was reasoned and recorded
// again every sweep.
func peerBefore(a, b finding.Finding) bool {
	if ra, rb := peerBandRank(a.ScoreBand), peerBandRank(b.ScoreBand); ra != rb {
		return ra > rb
	}
	if ka, kb := peerKindRank(a), peerKindRank(b); ka != kb {
		return ka < kb
	}
	if sa, sb := peerSeverityRank(a.Severity), peerSeverityRank(b.Severity); sa != sb {
		return sa > sb
	}
	if a.KnownExploited != b.KnownExploited {
		return a.KnownExploited
	}
	if a.CheckID != b.CheckID {
		return a.CheckID < b.CheckID
	}
	return a.ID < b.ID
}

// peerKindRank puts a threat detection first and a package advisory last.
func peerKindRank(f finding.Finding) int {
	switch {
	case f.Type == "threat":
		return 0
	case f.Type == "vulnerable_dependency" || f.Type == "package" || f.Source == "vm_vuln":
		return 2
	}
	return 1
}

// peerSeverityRank orders severities, critical highest; an unknown one ranks
// below every severity.
func peerSeverityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 5
	case finding.SeverityHigh:
		return 4
	case finding.SeverityMedium:
		return 3
	case finding.SeverityLow:
		return 2
	case finding.SeverityInfo:
		return 1
	}
	return 0
}

// peerBandRank orders score bands, page highest; an empty (unenriched) or
// unrecognised band ranks below every band.
func peerBandRank(band string) int {
	switch enrich.Band(band) {
	case enrich.BandPage:
		return 4
	case enrich.BandHigh:
		return 3
	case enrich.BandPipeline:
		return 2
	case enrich.BandMonitor:
		return 1
	}
	return 0
}

// flagPeers reads the resource's CSPM findings, the only source of an exposure
// flag (an exposure check, a public repository, a ciem_privesc path), for a
// resource whose full peer read hit its cap on other findings. known is false
// when this read failed or hit the cap too.
func (s *Service) flagPeers(ctx context.Context, resourceID string) ([]finding.Finding, bool) {
	peers, err := s.peers.List(ctx, finding.Filter{ResourceID: resourceID, Source: "cspm", Limit: finding.DefaultLimit})
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("resource_id", resourceID).
			Msg("respond: exposure peer findings query failed — exposure flags unmeasured")
		return nil, false
	}
	return peers, len(peers) < finding.DefaultLimit
}

// bestEffortRead is one read a pack takes, and what it reports when the read
// panics: its evidence unknown, never a measured-looking zero.
type bestEffortRead struct {
	name    string
	read    func()
	unknown func()
}

// readAll runs the reads at once and waits for them. The fan-out is the fixed
// handful of reads a pack takes, never data-sized. A panicking read is logged
// and reports unknown instead of crashing the caller.
func readAll(ctx context.Context, reads ...bestEffortRead) {
	var wg sync.WaitGroup
	for _, r := range reads {
		wg.Go(func() {
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(ctx).Error().Any("panic", p).Str("read", r.name).
						Msg("respond: context read panicked — reported unknown")
					r.unknown()
				}
			}()
			r.read()
		})
	}
	wg.Wait()
}
