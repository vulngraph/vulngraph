package respond

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// RepositoryLineage reads distinct typed endpoints with a one-row truncation
// witness. asset.Service enforces the limits in ClickHouse.
type RepositoryLineage interface {
	LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error)
	LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error)
	// RepoSBOMCoverage says how many repositories had their SBOM read: without
	// it a missing depends_on edge cannot be told from a repository never read.
	RepoSBOMCoverage(ctx context.Context) (asset.RepoSBOMCoverage, error)
}

type LineageRead string

const (
	LineageUnavailable LineageRead = "unavailable"
	LineageComplete    LineageRead = "complete"
	LineageTruncated   LineageRead = "truncated"
	// LineageUnknown: the depends_on edges were read, but the SBOMs of some
	// repositories (or of every one) were not, so the repositories listed may not
	// be all of them and an empty list is not a clean answer.
	LineageUnknown LineageRead = "unknown"
)

// InventoryReader reports which container runtimes have a workload inventory,
// the half of the deploy-state decision the graph cannot answer itself.
// asset.Service satisfies it.
type InventoryReader interface {
	WorkloadInventory(ctx context.Context) (asset.WorkloadInventory, error)
}

// SupplyChainPath traces where a vulnerable package is declared and runs:
// repository dependencies and deployments, and the container images and hosts
// that carry it to the workloads running them. WorkloadRead describes the
// workload reads across ALL of those lineages; a complete read of one cannot
// fill a gap in another, and a lineage never read is not complete.
type SupplyChainPath struct {
	RepoIDs []string
	// Workloads are the repository deployment targets plus the workloads and
	// hosts running the package through an image or an inventory, capped at
	// maxWorkloads. Running counts the latter: fresh runs_image or runs_package
	// evidence, which unlike a repository deployment link says the package is
	// present at runtime.
	Workloads    []WorkloadSummary
	Running      int
	RepoRead     LineageRead
	WorkloadRead LineageRead
	// SBOM is how many repositories had their SBOM read. It means something
	// only when SBOMKnown: otherwise the coverage read failed, and RepoRead is
	// LineageUnknown whatever the edges said.
	SBOM      asset.RepoSBOMCoverage
	SBOMKnown bool
	// DeployState is decided by asset.ClassifyDeploy, the same call the scorer
	// makes. DeployUnknown whenever the lineage was not read.
	DeployState asset.DeployState
	// InventoryGap says which container runtimes lack a workload inventory when
	// that is why DeployState is unknown.
	InventoryGap string
	// ExposureTier is the strongest exposed_to_internet tier among Workloads
	// (asset.PublicAccessConfirmed, PublicAccessPossible, or PublicAccessNone),
	// or ExposureModeledPath when no workload's edge shows exposure but the
	// finding's must-fix verdict rests on a modeled path to one
	// (noteModeledReach). Meaningful only when ExposureKnown: an unread lineage
	// or unknown deploy state is exposure unmeasured, never none.
	ExposureTier  string
	ExposureKnown bool
	// fingerprintExposureKnown is ExposureKnown judged with the repository read
	// the fingerprint carries (fingerprintRepoRead), so a deferred SBOM inside
	// the tolerance does not re-reason every package finding through exposure.
	// exposureApplied records that the pack's exposure came from this path.
	fingerprintExposureKnown bool
	exposureApplied          bool
	// runtimeOnly marks a distro package (asset.RuntimeOnlyPackage): it ships
	// through the images and hosts that run it, so an unread repository SBOM
	// lineage leaves no other deploy path open, and its exposure rests on the
	// runtime lineage. Must-fix decides contained the same way.
	runtimeOnly bool
	// runtimeProven is asset.RuntimeProven over the walk: deployed, untruncated,
	// and for an image every container runtime inventoried, so the workloads
	// listed are every place it runs. Must-fix's contained needs the same.
	runtimeProven bool
}

// applyExposure sets the workloads' rolled-up exposure as the package's own.
func (p *SupplyChainPath) applyExposure(e *ExposureFlags) {
	e.EdgeTier, e.EdgeKnown = p.ExposureTier, p.ExposureKnown
	p.exposureApplied = true
	if e.EdgeTier == asset.PublicAccessConfirmed {
		e.InternetFacing = true
	}
}

// noteModeledReach records that the finding's must-fix verdict found a modeled
// internet path to a workload running the package. The lineage read sees only
// direct exposure edges, so without this a response would say the workloads'
// exposure is unknown beside a verdict that rests on their reach. A positive
// path is known whatever the reads missed, as a possible-tier edge is; a direct
// edge the read found is stronger evidence and stands.
func (p *SupplyChainPath) noteModeledReach() {
	if p.ExposureKnown && (p.ExposureTier == asset.PublicAccessConfirmed || p.ExposureTier == asset.PublicAccessPossible) {
		return
	}
	p.ExposureTier, p.ExposureKnown, p.fingerprintExposureKnown = ExposureModeledPath, true, true
}

// fingerprintParts are the lineage inputs that change the evidence presented to
// the reasoner: repository identities, read coverage, SBOM coverage and deploy
// state. The workloads are fingerprintMembers.
func (p *SupplyChainPath) fingerprintParts() []string {
	parts := []string{"sc:repo_read=" + string(p.fingerprintRepoRead()), "sc:workload_read=" + string(p.WorkloadRead),
		fmt.Sprintf("sc:sbom_not_enabled=%t", p.SBOMKnown && p.SBOM.NotEnabled > 0), "sc:deploy=" + string(p.DeployState)}
	for _, id := range p.RepoIDs {
		parts = append(parts, fmt.Sprintf("sc:repo=%q", id))
	}
	return parts
}

// fingerprintMembers are the workloads running the package, by id: the plan is
// reasoned again when they change, but a rollout replaces its pods and tasks,
// so they are no evidence of a new decision (reasoncache Members).
func (p *SupplyChainPath) fingerprintMembers() []string {
	parts := make([]string, 0, len(p.Workloads))
	for _, w := range p.Workloads {
		parts = append(parts, fmt.Sprintf("sc:workload=%q %q", w.ID, w.Type))
	}
	return parts
}

// State is the deploy state, unknown when the path never decided one: an empty
// state must not render as a measurement.
func (p *SupplyChainPath) State() asset.DeployState {
	if p.DeployState == "" {
		return asset.DeployUnknown
	}
	return p.DeployState
}

func readWorst(a, b LineageRead) LineageRead {
	if a == LineageUnavailable || b == LineageUnavailable {
		return LineageUnavailable
	}
	if a == LineageTruncated || b == LineageTruncated {
		return LineageTruncated
	}
	return LineageComplete
}

func (s *Service) buildSupplyChainPath(ctx context.Context, packageID string) *SupplyChainPath {
	path := unreadSupplyChain(packageID)
	if s.repoLineage == nil || packageID == "" {
		return path
	}
	var ev asset.DeployEvidence
	types := map[string]string{}
	running := map[string]bool{}

	repoWorkloadRead := s.readRepositoryPath(ctx, packageID, path, types)
	ev.Lineage = len(path.RepoIDs) > 0

	runtimeRead, imageLineage, runtimeLineage := s.readRuntimePath(ctx, packageID, types, running)
	ev.ImageLineage = imageLineage
	ev.Lineage = ev.Lineage || runtimeLineage

	path.WorkloadRead = readWorst(repoWorkloadRead, runtimeRead)
	ev.Running = len(types) > 0
	path.Running = len(running)
	for id, typ := range types {
		path.Workloads = append(path.Workloads, WorkloadSummary{ID: id, Type: typ})
	}
	sort.Slice(path.Workloads, func(i, j int) bool { return path.Workloads[i].ID < path.Workloads[j].ID })
	if len(path.Workloads) > maxWorkloads {
		// The list is a display sample: workloads past it were not inspected, so
		// the read is truncated and their exposure unknown.
		path.Workloads = path.Workloads[:maxWorkloads]
		path.WorkloadRead = readWorst(path.WorkloadRead, LineageTruncated)
	}
	ev.Truncated = path.RepoRead == LineageTruncated || path.WorkloadRead == LineageTruncated

	path.DeployState, path.InventoryGap = s.deployState(ctx, path, ev)
	s.rollUpExposure(ctx, path)
	return path
}

// unreadSupplyChain is a package's supply-chain path before any lineage is
// read: every read unavailable and the deploy state unknown.
func unreadSupplyChain(packageID string) *SupplyChainPath {
	return &SupplyChainPath{RepoRead: LineageUnavailable, WorkloadRead: LineageUnavailable, DeployState: asset.DeployUnknown,
		runtimeOnly: asset.RuntimeOnlyPackage(packageID)}
}

// readRepositoryPath is the SBOM lineage: package ← depends_on ← repo →
// deploys_to → workload. It fills path.RepoIDs and RepoRead and returns the
// workload read of the repositories actually checked.
func (s *Service) readRepositoryPath(ctx context.Context, packageID string, path *SupplyChainPath, types map[string]string) LineageRead {
	repos, truncated, err := s.repoLineage.LineageSources(ctx, []string{packageID}, "depends_on", maxRepos)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("package_id", packageID).Msg("respond: repository lineage read failed")
		return LineageUnavailable
	}
	path.RepoRead = LineageComplete
	if truncated {
		path.RepoRead = LineageTruncated
	}
	// A truncated read is already not a complete answer; the coverage read would
	// only add a query to a lookup that hit its cap.
	if path.RepoRead == LineageComplete {
		coverage, coverageErr := s.repoLineage.RepoSBOMCoverage(ctx)
		path.SBOM, path.SBOMKnown = coverage, coverageErr == nil
		if !path.sbomFullyRead() {
			path.RepoRead = LineageUnknown
		}
	}
	seen := map[string]bool{}
	for _, e := range repos {
		if e.SrcType == "github_repo" && e.SrcID != "" && !seen[e.SrcID] {
			path.RepoIDs = append(path.RepoIDs, e.SrcID)
			seen[e.SrcID] = true
		}
	}
	sort.Strings(path.RepoIDs)
	if len(path.RepoIDs) == 0 {
		return LineageComplete
	}
	targets, truncated, err := s.repoLineage.LineageTargets(ctx, path.RepoIDs, "deploys_to", maxWorkloads)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("package_id", packageID).Msg("respond: repository deployment read failed")
		return LineageUnavailable
	}
	for _, e := range targets {
		if e.DstID != "" {
			addWorkloadType(types, e.DstID, e.DstType)
		}
	}
	if truncated {
		return LineageTruncated
	}
	return LineageComplete
}

// readRuntimePath is the image and host lineage: package ← runs_package ←
// container_image ← runs_image ← workload, and package ← runs_package ← VM.
// Workloads it finds are added to types and running.
func (s *Service) readRuntimePath(ctx context.Context, packageID string, types map[string]string, running map[string]bool) (read LineageRead, imageLineage, lineage bool) {
	sources, truncated, err := s.repoLineage.LineageSources(ctx, []string{packageID}, "runs_package", asset.MaxLineageImages+asset.MaxLineageVMs)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("package_id", packageID).Msg("respond: package runtime lineage read failed")
		return LineageUnavailable, false, false
	}
	read = LineageComplete
	if truncated {
		read = LineageTruncated
	}
	var imageIDs []string
	vms := 0
	for _, e := range sources {
		switch {
		case e.SrcID == "":
		case graphschema.IsVMType(e.SrcType):
			vms++
			if vms > asset.MaxLineageVMs {
				read = LineageTruncated
				continue
			}
			addWorkloadType(types, e.SrcID, e.SrcType)
			running[e.SrcID] = true
		default:
			imageIDs = append(imageIDs, e.SrcID)
		}
	}
	lineage = len(sources) > 0
	if len(imageIDs) == 0 {
		return read, false, lineage
	}
	runners, err := asset.ImageRunnersOf(ctx, s.repoLineage, imageIDs, asset.MaxLineageImages, asset.MaxLineageWorkloads)
	if err != nil {
		return LineageUnavailable, true, lineage
	}
	if runners.Truncated {
		read = LineageTruncated
	}
	for _, w := range runners.Workloads {
		addWorkloadType(types, w.SrcID, w.SrcType)
		running[w.SrcID] = true
	}
	return read, true, lineage
}

// addWorkloadType records a workload's type; the same id seen with two types is
// "unknown" rather than either.
func addWorkloadType(types map[string]string, id, typ string) {
	if prev, found := types[id]; found && prev != typ {
		types[id] = "unknown"
		return
	}
	types[id] = typ
}

// deployState decides the tri-state. An unread lineage is unknown without
// consulting the inventory: nothing was observed that coverage could vouch for.
//
// The inventory is also read for a running package in an image, for the
// runtime proof (path.runtimeProven); a failed read then leaves it deployed
// but unproven.
func (s *Service) deployState(ctx context.Context, path *SupplyChainPath, ev asset.DeployEvidence) (asset.DeployState, string) {
	if !ev.Running && (path.RepoRead == LineageUnavailable || path.WorkloadRead == LineageUnavailable) {
		return asset.DeployUnknown, ""
	}
	// gap is only ever the coverage of an inventory that was read, or why it
	// was not: the zero inventory of a read never made is no statement.
	var inv asset.WorkloadInventory
	gapOf := func(asset.WorkloadInventory) string { return "" }
	if asset.NeedsInventory(ev) && s.inventory != nil {
		var err error
		if inv, err = s.inventory.WorkloadInventory(ctx); err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("respond: workload inventory read failed — deploy state or its runtime proof reported as unknown")
			if !ev.Running {
				return asset.DeployUnknown, ""
			}
			inv = asset.WorkloadInventory{}
			gapOf = func(asset.WorkloadInventory) string { return "the workload inventory could not be read" }
		} else {
			gapOf = asset.WorkloadInventory.Gap
		}
	}
	path.runtimeProven = asset.RuntimeProven(ev, inv)
	state := asset.ClassifyDeploy(ev, inv)
	if state == asset.DeployUnknown || state == asset.DeployDeployed && ev.ImageLineage && !path.runtimeProven {
		return state, gapOf(inv)
	}
	return state, ""
}

// rollUpExposure sets the strongest exposure tier among the workloads running
// the package. The package itself carries no exposed_to_internet edge, so
// exposure can only come from where it runs.
func (s *Service) rollUpExposure(ctx context.Context, path *SupplyChainPath) {
	// A measured exposure needs every place the package runs: absent from
	// every inventoried runtime, or deployed with the runtime proof. The same
	// rule decides must-fix's contained (enrich supplyChainContained).
	rest := path.WorkloadRead == LineageComplete && (path.DeployState == asset.DeployAbsent || path.runtimeProven)
	// An unread SBOM lineage (LineageUnknown) is no gap for a distro package:
	// its runtime lineage is its only deploy path.
	sbomGapOnly := path.runtimeOnly && path.RepoRead == LineageUnknown
	known := (path.RepoRead == LineageComplete || sbomGapOnly) && rest
	fpKnown := (path.fingerprintRepoRead() == LineageComplete || sbomGapOnly) && rest
	tier := asset.PublicAccessNone
	for _, w := range path.Workloads {
		t, ok, _ := s.exposureEdgeTier(ctx, w.ID)
		if !ok {
			known, fpKnown = false, false
			continue
		}
		switch t {
		case asset.PublicAccessConfirmed:
			path.ExposureTier, path.ExposureKnown, path.fingerprintExposureKnown = asset.PublicAccessConfirmed, true, true
			return
		case asset.PublicAccessPossible:
			tier = asset.PublicAccessPossible
		}
	}
	path.ExposureTier, path.ExposureKnown = tier, known || tier == asset.PublicAccessPossible
	path.fingerprintExposureKnown = fpKnown || tier == asset.PublicAccessPossible
}

// sbomUnreadTolerance is the share of readable repository SBOMs, as 1 in N, that
// may be unread before the reasoning fingerprint treats the repository read as
// unknown. See fingerprintRepoRead.
//
// The tolerance has no time limit and does not tell a deferred repository from
// one that fails every sweep: coverage records only that a repository is
// unread, not why or for how long. A stable group of failing repositories at or
// under the tolerance therefore keeps a verdict reasoned at full coverage
// cached, while the narrative and the displayed exposure, which read RepoRead
// and not this bucket, say unknown. The trade-off is deliberate: telling the two apart would need a
// per-repository failure age in the coverage read.
const sbomUnreadTolerance = 10

// fingerprintRepoRead is the repository read the reasoning fingerprint carries.
// RepoRead is estate-wide: every supply-chain finding shares it, so a single
// repository whose SBOM is deferred for a sweep would flip all of them from
// complete to unknown and send each back to the LLM. The narrative says exactly
// what was read; the fingerprint only changes when coverage is materially
// worse, which here means more than 1 readable SBOM in sbomUnreadTolerance
// unread (or no coverage at all).
func (p *SupplyChainPath) fingerprintRepoRead() LineageRead {
	if p.RepoRead == LineageUnknown && p.SBOMKnown && p.SBOM.Read > 0 && p.SBOM.Unread*sbomUnreadTolerance <= p.SBOM.Total() {
		return LineageComplete
	}
	return p.RepoRead
}

// notCoveredSentence names the repositories whose dependency graph is off:
// their dependencies are not covered, so they are never read as clean.
func (p *SupplyChainPath) notCoveredSentence() string {
	if !p.SBOMKnown || p.SBOM.NotEnabled == 0 {
		return ""
	}
	n := p.SBOM.NotEnabled
	return fmt.Sprintf("%d %s no dependency graph and %s not covered.", n, countNoun(int(n), "repository has", "repositories have"), countNoun(int(n), "is", "are"))
}

// sbomFullyRead reports whether every repository expected to have an SBOM had
// it read. No repositories at all is no coverage, not full coverage.
func (p *SupplyChainPath) sbomFullyRead() bool {
	return p.SBOMKnown && p.SBOM.FullyRead()
}

// coverageSentence says how much of the estate's SBOMs stand behind the
// repository list.
func (p *SupplyChainPath) coverageSentence() string {
	switch {
	case !p.SBOMKnown:
		return "Repository SBOM coverage could not be read, so other repositories may also depend on it."
	case p.SBOM.Read == 0:
		return "No repository SBOM has been read, so other repositories may also depend on it."
	}
	return fmt.Sprintf("Only %d of %d repository SBOMs were read, so other repositories may also depend on it.", p.SBOM.Read, p.SBOM.Total())
}

// ReportedWorkloadRead is WorkloadRead as a reader is told it. A complete read
// of the lineage edges is not a complete answer while a container runtime has
// no workload inventory (InventoryGap): workloads there were never observed,
// so the read is unknown, never complete.
func (p *SupplyChainPath) ReportedWorkloadRead() LineageRead {
	if p.WorkloadRead == LineageComplete && p.InventoryGap != "" {
		return LineageUnknown
	}
	return p.WorkloadRead
}

// Summary is the evidence statement shared by the human narrative and the
// reasoning prompt. Counts describe only the observed endpoints.
func (p *SupplyChainPath) Summary() string {
	if p == nil {
		return "Repository deployment lineage is unavailable."
	}
	var parts []string
	switch {
	case p.RepoRead != LineageComplete && p.RepoRead != LineageTruncated && p.RepoRead != LineageUnknown:
		parts = append(parts, "Repository deployment lineage is unavailable.")
	case len(p.RepoIDs) > 0:
		n := len(p.RepoIDs)
		parts = append(parts, fmt.Sprintf("Repository SBOMs link this package to %d distinct %s.", n, countNoun(n, "repository", "repositories")))
	case p.RepoRead == LineageUnknown:
		parts = append(parts, "No repository dependency link was found, but that is unknown rather than clean.")
	case p.RepoRead == LineageComplete:
		parts = append(parts, "No repository dependency link was found for this package among the repositories whose SBOM was read.")
	}
	if p.RepoRead == LineageUnknown {
		parts = append(parts, p.coverageSentence())
		if p.runtimeOnly {
			parts = append(parts, "This is a distro package, which ships through the images and hosts that run it rather than repository manifests, so its exposure rests on the runtime lineage.")
		}
	}
	if s := p.notCoveredSentence(); s != "" {
		parts = append(parts, s)
	}
	if p.RepoRead == LineageTruncated {
		parts = append(parts, "The repository lookup was truncated.")
	}
	if n := len(p.Workloads); n > 0 {
		parts = append(parts, fmt.Sprintf("Links from the repositories, images and hosts checked lead to %d distinct %s.", n, countNoun(n, "workload", "workloads")))
		if p.Running == 0 {
			parts = append(parts, "Runtime package presence needs separate evidence.")
		}
	} else if p.WorkloadRead == LineageComplete && len(p.RepoIDs) > 0 {
		parts = append(parts, "No workload deployment link was found for the repositories checked.")
	}
	switch p.WorkloadRead {
	case LineageTruncated:
		parts = append(parts, "The workload lookup was truncated.")
	case LineageComplete:
	default:
		parts = append(parts, "Workload deployment evidence is unavailable.")
	}
	switch p.DeployState {
	case asset.DeployDeployed:
		if p.Running > 0 {
			parts = append(parts, fmt.Sprintf("Deploy state: deployed (%d %s run it at runtime).", p.Running, countNoun(p.Running, "workload", "workloads")))
		} else {
			parts = append(parts, "Deploy state: deployed (through a repository deployment link; no runtime evidence).")
		}
		if p.InventoryGap != "" {
			parts = append(parts, "Other workloads may run it too: "+p.InventoryGap+".")
		}
	case asset.DeployAbsent:
		parts = append(parts, "Deploy state: absent from every inventoried runtime. No workload was found running this package, and every container runtime Vulngraph collects has a workload inventory.")
	default:
		reason := "the workload lineage was not fully read"
		if p.InventoryGap != "" {
			reason = p.InventoryGap
		}
		parts = append(parts, "Deploy state: unknown ("+reason+"). A missing workload link is not evidence that none exists.")
	}
	return strings.Join(parts, " ")
}

func countNoun(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}
