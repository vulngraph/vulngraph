package enrich

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// maxSupplyChainRepos caps how many dependent repos a single package's
// traversal considers. A heavily-depended-on package (golang.org/x/net has
// hundreds of live dependents) would otherwise turn one finding's enrich into
// an unbounded fan-out of edge/the graph engine lookups. Beyond the cap the traversal is a
// best-effort sample, not exhaustive — the same truncate-the-slice pattern
// used for every other bounded graph read in this codebase (graphstore's
// maxQueryItems, asset.Service's maxNodeBudget), not a new mechanism.
const maxSupplyChainRepos = 200

// maxSupplyChainImages caps the container-image lineage fan-out the same way
// maxSupplyChainRepos caps the repo fan-out: a widely-used base-image package
// (glibc, openssl) is referenced by many images, each run by many pods. Beyond
// the cap the traversal is a best-effort sample — enough to establish "runs on
// an exposed pod", never an exhaustive walk.
const maxSupplyChainImages = asset.MaxLineageImages

// maxSupplyChainWorkloads caps reposDeployExposure's second hop
// (workloads → exposed_to_internet) the same way imageDeployExposure caps its
// podIDs before the equivalent hop. maxSupplyChainRepos bounds the FIRST hop's
// input, not the workload count it fans out to — one repo's deploys_to can
// point at many CI/CD environments/regions, so a capped repo set can still
// produce a much larger workload list. Unbounded, that list feeds a ClickHouse
// CHIn (values interpolated into the query text, not true bind parameters),
// which can exceed max_query_size.
const maxSupplyChainWorkloads = asset.MaxLineageWorkloads

// LineageProvider walks the supply-chain → cloud edges: package ← repo (depends_on)
// and repo → workload (deploys_to) → exposed_to_internet. Satisfied by asset.Service.
//
// The outbound hops are typed (EdgesOutBatch), never an untyped "every edge out
// of these ids" read: a VM carries one runs_package edge per installed package
// (~1k each), so an untyped read of 200 VMs to find one exposed_to_internet edge
// pulled ~200k rows per package finding.
type LineageProvider interface {
	LineageSources(context.Context, []string, string, int) ([]asset.Edge, bool, error)
	LineageTargets(context.Context, []string, string, int) ([]asset.Edge, bool, error)
	AnyConfirmedExposure(context.Context, []string) (bool, error)
}

// deployExposure is what one lineage walk established. truncated reports that a
// fan-out cap cut the walk short, so a negative exposed is a SAMPLE, not a
// measurement: the unvisited remainder may be exposed. Nothing may demote a
// finding to contained on a truncated walk.
type deployExposure struct {
	lineage, imageLineage, deployed, exposed, truncated bool
	// images is how many distinct container images ship the package (a
	// floor when truncated).
	images int
}

// unknownDeployPoints is the factor a package earns when nothing was found
// running it but the absence is not proven (asset.DeployUnknown). It is sized so
// a critical (base 40) with an unread lineage reaches ThresholdPipeline: an
// unread lineage must be reasoned about, not filed under monitor.
const unknownDeployPoints = 10

// InventoryProvider reports which container runtimes have a workload inventory.
// Satisfied by asset.Service.
type InventoryProvider interface {
	WorkloadInventory(context.Context) (asset.WorkloadInventory, error)
}

// EngineDeployGraph queries the graph engine for workloads deployed from repos and their
// internet-exposure status via the pre-computed Exposed node signal. Replaces
// steps 2+3 of the SupplyChainExposure CH traversal with a single graph engine call.
// Optional — nil falls back to the CH lineage path (EdgesOutBatch).
type EngineDeployGraph interface {
	// DeployedExposure returns whether any workload deployed from repoIDs exists
	// and whether any such workload is internet-exposed (graph engine Exposed signal).
	DeployedExposure(ctx context.Context, repoIDs []string) (anyDeployed, anyExposed bool, err error)
}

// SupplyChainExposure scores a vulnerable-dependency finding by whether the
// package actually runs on something internet-exposed — the question a flat SCA
// tool can't answer. It walks two reachability lineages and floors a
// confirmed internet-exposed path into the reasoning pipeline:
//
//	repo:  package ← depends_on ← repo → deploys_to → workload → exposed_to_internet
//	image: package ← runs_package ← container_image ← runs_image ← workload → exposed_to_internet
//
// The graph engine (optional): when set, steps 2+3 (repos → workloads → exposure) use the graph engine
// node signals instead of CH edge queries, eliminating 2 of 3 sequential CH hops.
//
// A confirmed malicious package (isMaliciousPackage) is deliberately exempt
// from this exposure-based scoring — see CriticalFloor (sources_critical_floor.go)
// and assessSupplyChainMustFix (mustfix.go) for where its urgency/score come
// from instead. Do not add a MAL-* branch here too.
type SupplyChainExposure struct {
	Graph  LineageProvider   // CH: depends_on edges into the package (always CH)
	Engine EngineDeployGraph // optional the graph engine: deploys_to + Exposed signal (nil = CH path)
	// Fleets lists the per-fleet vm_vuln findings and the base-image root-cause
	// findings (optional; nil = a package finding always speaks for its runners
	// too). See FleetCanonical and AlertCarrier.
	Fleets FleetFindingLister
	Reach  ReachProvider
	// Exposure confirms a workload the walk reads as unreachable. Optional:
	// nil confirms nothing, so such a workload's exposure is unknown.
	Exposure WorkloadExposureReader
	// Inventory decides whether "no workload runs this" is an observation.
	// Optional: nil never proves absence, so such a package is deploy-unknown.
	Inventory InventoryProvider
	// Coverage says whether every repository SBOM was read (RepoSBOMFullyRead).
	// Optional: nil never vouches for the repository lineage.
	Coverage SBOMCoverageProvider
}

// SBOMCoverageProvider reports how many repository SBOMs were read. Satisfied
// by asset.Service.
type SBOMCoverageProvider interface {
	RepoSBOMCoverage(context.Context) (asset.RepoSBOMCoverage, error)
}

// RepoSBOMFullyRead implements SupplyChainReachProvider: whether the
// repository lineage names every repository that could ship a package.
func (s SupplyChainExposure) RepoSBOMFullyRead(ctx context.Context) (bool, error) {
	if s.Coverage == nil {
		return false, nil
	}
	cov, err := s.Coverage.RepoSBOMCoverage(ctx)
	if err != nil {
		return false, fmt.Errorf("RepoSBOMFullyRead: %w", err)
	}
	return cov.FullyRead(), nil
}

func (SupplyChainExposure) Name() string { return "supply_chain_exposure" }

// lineage is Graph with its reads shared within an enrich page (pageMemo): the
// scoring source, the KEV floor, the must-fix assessment and the fleet check
// all walk the same package, and so do the page's other findings on it.
func (s SupplyChainExposure) lineage() LineageProvider { return pageLineage{s.Graph} }

func (s SupplyChainExposure) Evaluate(ctx context.Context, f finding.Finding) (Factor, bool, error) {
	if !isSupplyChainPackage(f) && !isSupplyChainImage(f) {
		return Factor{}, false, nil
	}
	canonical, instances, err := s.FleetCanonical(ctx, f)
	if err != nil {
		return Factor{}, false, err
	}
	if canonical {
		// The fleets carry this package's urgency on the hosts themselves, each
		// with its own reachability and KEV floor, so one KEV CVE on ten fleets
		// pages ten times, not eleven. The package copy is capped below page even
		// over a page floor (Factor.RootCause) — it stays visible and linked.
		return Factor{Source: s.Name(), RootCause: true, Detail: fleetCanonicalDetail(instances)}, true, nil
	}
	var w *deployResult
	if isSupplyChainImage(f) {
		w, err = s.imageWalk(ctx, f.ResourceID)
	} else {
		w, err = s.deployWalk(ctx, f.ResourceID)
	}
	if err != nil {
		return Factor{}, false, err
	}
	de, state, inv := w.de, w.state, w.inv
	subject := "package"
	if isSupplyChainImage(f) {
		subject = "image"
	}
	if !de.deployed {
		// Only a package in a container image whose runtime may be unread is
		// scored on that doubt. One with no lineage at all, or only a repository
		// dependency, keeps scoring on what was observed, as before deploy state.
		if state == asset.DeployAbsent || !de.imageLineage {
			return Factor{}, false, nil
		}
		return Factor{
			Source: s.Name(),
			Points: unknownDeployPoints,
			Detail: "deploy state unknown: no workload found running the " + subject + ", but " + unknownDeployReason(de, inv),
		}, true, nil
	}
	if de.exposed {
		if reason, downrated := advisoryDownrated(f); downrated {
			// Same rule as must-fix: exposure earns its points, not the
			// pipeline floor, for a CVE its own advisory calls a non-issue.
			return Factor{Source: s.Name(), Points: 20, Detail: "vulnerable " + subject + " runs on a workload with a modeled internet path; not floored: " + reason}, true, nil
		}
		return Factor{
			Source: s.Name(),
			Points: 20,
			Floor:  ThresholdPipeline,
			Detail: "vulnerable " + subject + " runs on a workload with a modeled internet path",
		}, true, nil
	}
	return Factor{
		Source: s.Name(),
		Points: 10,
		Detail: "vulnerable " + subject + " runs on a deployed workload",
	}, true, nil
}

// PackageDeployExposure implements enrich.SupplyChainReachProvider (mustfix.go):
// the must-fix classifier's package-purl reachability lookup, reusing the exact
// traversal Evaluate scores with — so scoring and must-fix classification can
// never disagree about what "reachable" means for a supply-chain finding.
func (s SupplyChainExposure) PackageDeployExposure(ctx context.Context, packageID string) (anyDeployed, anyExposed, truncated bool, err error) {
	de, err := s.packageDeployExposure(ctx, packageID)
	return de.deployed, de.exposed, de.truncated, err
}

// PackageDeployState is the package's tri-state deploy state and the coverage
// it was decided against. Scoring (the supply-chain factor, the KEV floor) and
// the respond context decide it through asset.ClassifyDeploy, never separately.
func (s SupplyChainExposure) PackageDeployState(ctx context.Context, packageID string) (asset.DeployState, asset.WorkloadInventory, error) {
	w, err := s.deployWalk(ctx, packageID)
	if err != nil {
		return asset.DeployUnknown, asset.WorkloadInventory{}, err
	}
	return w.state, w.inv, nil
}

// deployResult is one package's lineage walk and the state decided from it.
type deployResult struct {
	once  sync.Once
	de    deployExposure
	state asset.DeployState
	inv   asset.WorkloadInventory
	// proven is asset.RuntimeProven over the walk: every place the package
	// runs was found, so their exposure is its own.
	proven bool
	err    error
}

// deployMemo shares one walk per package between the sources of a single
// enrichment pass, which evaluate concurrently: the supply-chain factor and the
// KEV floor both need it.
type deployMemo struct {
	mu      sync.Mutex
	entries map[string]*deployResult
}

type deployMemoKey struct{}

// withDeployMemo scopes a walk memo to one enrichment pass.
func withDeployMemo(ctx context.Context) context.Context {
	return context.WithValue(ctx, deployMemoKey{}, &deployMemo{entries: map[string]*deployResult{}})
}

// deployWalk walks the package's lineage and decides its deploy state, once per
// pass when ctx carries a memo.
func (s SupplyChainExposure) deployWalk(ctx context.Context, packageID string) (*deployResult, error) {
	res := &deployResult{}
	if m, ok := ctx.Value(deployMemoKey{}).(*deployMemo); ok {
		m.mu.Lock()
		if res = m.entries[packageID]; res == nil {
			res = &deployResult{}
			m.entries[packageID] = res
		}
		m.mu.Unlock()
	}
	res.once.Do(func() {
		if res.de, res.err = s.packageDeployExposure(ctx, packageID); res.err == nil {
			res.state, res.inv, res.proven, res.err = s.deployState(ctx, res.de)
		}
	})
	return res, res.err
}

// deployState reads the inventory only when it can change the answer or the
// runtime proof (asset.NeedsInventory): a package never linked to an image, or
// on a truncated walk, is decided without it. A package already running stays
// deployed when the read fails, but is then not proven.
func (s SupplyChainExposure) deployState(ctx context.Context, de deployExposure) (asset.DeployState, asset.WorkloadInventory, bool, error) {
	ev := asset.DeployEvidence{Lineage: de.lineage, ImageLineage: de.imageLineage, Running: de.deployed, Truncated: de.truncated}
	var inv asset.WorkloadInventory
	if asset.NeedsInventory(ev) && s.Inventory != nil {
		var err error
		if inv, err = s.Inventory.WorkloadInventory(ctx); err != nil {
			if !ev.Running {
				return asset.DeployUnknown, asset.WorkloadInventory{}, false, fmt.Errorf("deploy state: %w", err)
			}
			inv = asset.WorkloadInventory{}
		}
	}
	return asset.ClassifyDeploy(ev, inv), inv, asset.RuntimeProven(ev, inv), nil
}

// PackageRuntimeProven implements SupplyChainReachProvider: whether the
// package's walk found every place it runs (asset.RuntimeProven).
func (s SupplyChainExposure) PackageRuntimeProven(ctx context.Context, packageID string) (bool, error) {
	w, err := s.deployWalk(ctx, packageID)
	if err != nil {
		return false, fmt.Errorf("PackageRuntimeProven: %w", err)
	}
	return w.proven, nil
}

// PackageImages implements SupplyChainReachProvider: how many container
// images ship the package, and whether that is a floor (the walk was cut).
func (s SupplyChainExposure) PackageImages(ctx context.Context, packageID string) (int, bool, error) {
	w, err := s.deployWalk(ctx, packageID)
	if err != nil {
		return 0, false, fmt.Errorf("PackageImages: %w", err)
	}
	return w.de.images, w.de.truncated, nil
}

// unknownDeployReason says why an unrun package is not proven absent, most
// specific cause first.
func unknownDeployReason(de deployExposure, inv asset.WorkloadInventory) string {
	switch {
	case de.truncated:
		return "the lineage walk hit a fan-out cap"
	case inv.Gap() != "":
		return inv.Gap()
	}
	return "workload inventory coverage could not be read"
}

// RepoDeployExposure implements enrich.SupplyChainReachProvider (mustfix.go) for
// a finding whose resource is the REPOSITORY itself rather than a package purl —
// a GitHub code-scanning (SAST) alert. It runs steps 2+3 of the repo lineage
// (repo → deploys_to → workload → exposed_to_internet), skipping step 1's
// depends_on hop because the repo is already the traversal's starting point.
//
// Reusing repoDeployExposure's own steps 2+3 rather than a second traversal is
// deliberate: "deployed" and "internet-exposed" must mean the same thing for a
// vulnerable dependency and for vulnerable first-party code in the same repo.
func (s SupplyChainExposure) RepoDeployExposure(ctx context.Context, repoID string) (anyDeployed, anyExposed, truncated bool, err error) {
	if repoID == "" {
		return false, false, false, nil
	}
	de, err := s.reposDeployExposure(ctx, []string{repoID})
	return de.deployed, de.exposed, de.truncated, err
}

// packageDeployExposure walks EVERY lineage a package can reach a running,
// internet-facing workload through, and OR-combines them:
//
//	repo:  package ← depends_on ← repo → deploys_to → workload → exposed_to_internet
//	image: package ← runs_package ← container_image ← runs_image ← workload → exposed_to_internet
//	vm:    package ← runs_package ← ec2_instance/gce_instance → exposed_to_internet
//
// The image path is what lets an image-vuln finding (internal/scanner/imagevuln)
// reach must_fix: those findings key on the same package purl / CVE
// as the SBOM feed, but their package is linked to a container_image, not a
// repo, so the repo path alone always reported "no lineage" for them.
//
// lineage reports whether ANY lineage links the package to anything at all
// (false → callers must not read deployed/exposed as negative evidence);
// deployed whether any (capped) dependent repo/image/VM is actually run;
// exposed whether any such deployment is internet-facing; truncated whether a
// cap cut any walk short (see deployExposure).
func (s SupplyChainExposure) packageDeployExposure(ctx context.Context, packageID string) (deployExposure, error) {
	repo, err := s.repoDeployExposure(ctx, packageID)
	if err != nil {
		return deployExposure{}, err
	}
	// A confirmed internet-exposed repo deployment is the strongest signal —
	// skip the image walk (nothing stronger to find).
	if repo.exposed {
		return repo, nil
	}

	// One runs_package read serves both runtime lineages: a VM source is a host
	// whose exposure is its own, an image source is reached through its pods.
	runEdges, truncated, err := s.lineage().LineageSources(ctx, []string{packageID}, "runs_package", maxSupplyChainImages+maxSupplyChainVMs)
	if err != nil {
		return deployExposure{}, err
	}
	vmEdges, imgEdges := splitVMSources(runEdges)

	img, err := s.imageDeployExposure(ctx, imgEdges)
	if err != nil {
		return deployExposure{}, err
	}
	if img.exposed {
		return img, nil
	}
	vm, err := s.vmDeployExposure(ctx, vmEdges)
	if err != nil {
		return deployExposure{}, err
	}
	return deployExposure{
		lineage:      repo.lineage || img.lineage || vm.lineage,
		imageLineage: img.lineage,
		images:       img.images,
		deployed:     repo.deployed || img.deployed || vm.deployed,
		exposed:      vm.exposed,
		truncated:    truncated || repo.truncated || img.truncated || vm.truncated,
	}, nil
}

// repoDeployExposure is the SBOM lineage: package ← depends_on ← repo →
// deploys_to → workload → exposed_to_internet.
func (s SupplyChainExposure) repoDeployExposure(ctx context.Context, packageID string) (deployExposure, error) {
	// Step 1: package ← repo (depends_on edges always from CH — not in the graph engine).
	depEdges, truncated, err := s.lineage().LineageSources(ctx, []string{packageID}, "depends_on", maxSupplyChainRepos)
	if err != nil {
		return deployExposure{}, err
	}
	repoIDs := uniqueSrcIDs(depEdges)
	if len(repoIDs) == 0 {
		return deployExposure{}, nil // package not linked to any repo — no lineage signal
	}
	truncated = truncated || len(repoIDs) > maxSupplyChainRepos
	if truncated {
		repoIDs = repoIDs[:min(len(repoIDs), maxSupplyChainRepos)]
	}

	// Steps 2+3: repos → workloads → internet.
	de, err := s.reposDeployExposure(ctx, repoIDs)
	de.lineage = true
	de.truncated = de.truncated || truncated
	return de, err
}

// reposDeployExposure is steps 2+3 of the repo lineage on their own: repos →
// deploys_to → workload → exposed_to_internet. Shared by repoDeployExposure
// (which reaches these repos through a package's depends_on edges) and
// RepoDeployExposure (whose finding names the repo directly).
func (s SupplyChainExposure) reposDeployExposure(ctx context.Context, repoIDs []string) (deployExposure, error) {
	// The graph engine path: single Neighbors call returning nodes with Exposed signal.
	if s.Engine != nil {
		wDeployed, wExposed, kErr := s.Engine.DeployedExposure(ctx, repoIDs)
		if kErr == nil && wExposed {
			return deployExposure{lineage: true, deployed: wDeployed, exposed: wExposed}, nil
		}
		// The graph engine error → fall through to CH path below.
	}

	// CH fallback: steps 2+3 as typed reads.
	repoOut, truncated, err := s.lineage().LineageTargets(ctx, repoIDs, "deploys_to", maxSupplyChainWorkloads)
	if err != nil {
		return deployExposure{}, err
	}
	workloadIDs := dstIDsOfType(repoOut, "deploys_to")
	if len(workloadIDs) == 0 {
		return deployExposure{lineage: true}, nil // shipped but no deployed workload found
	}
	truncated = truncated || len(workloadIDs) > maxSupplyChainWorkloads
	if truncated {
		workloadIDs = workloadIDs[:min(len(workloadIDs), maxSupplyChainWorkloads)]
	}

	exposed, unknown, err := s.workloadExposure(ctx, workloadIDs)
	if err != nil {
		return deployExposure{lineage: true, deployed: true}, err
	}
	return deployExposure{lineage: true, deployed: true, exposed: exposed, truncated: truncated || unknown}, nil
}

// imageDeployExposure is the container-image lineage: package ← runs_package ←
// container_image ← runs_image ← workload (k8s_pod, ecs_service, cloudrun_service)
// → exposed_to_internet. Membership comes from inventory; workload exposure
// also consults the resident internet-hops map for LB/ingress paths. Every hop
// is bounded, and missing reach evidence remains unknown. imgEdges are the
// package's non-VM runs_package edges (step 1, read once by the caller).
func (s SupplyChainExposure) imageDeployExposure(ctx context.Context, imgEdges []asset.Edge) (deployExposure, error) {
	imageIDs := uniqueSrcIDs(imgEdges)
	if len(imageIDs) == 0 {
		return deployExposure{}, nil // package not linked to any image — no image lineage
	}

	// One batched read covers all selected images and deduplicates workloads
	// in storage. Shared pods cannot consume the cap once per image.
	runners, err := asset.ImageRunnersOf(ctx, s.lineage(), imageIDs, maxSupplyChainImages, maxSupplyChainWorkloads)
	if err != nil {
		return deployExposure{lineage: true, imageLineage: true, images: len(imageIDs)}, err
	}
	if len(runners.Workloads) == 0 {
		// No fresh runs_image edge. Whether that means nothing runs it is the
		// caller's deploy-state question, never answered here.
		return deployExposure{lineage: true, imageLineage: true, images: len(imageIDs), truncated: runners.Truncated}, nil
	}

	// Step 3: pod → internet.
	podIDs := make([]string, len(runners.Workloads))
	for i, w := range runners.Workloads {
		podIDs[i] = w.SrcID
	}
	exposed, unknown, err := s.workloadExposure(ctx, podIDs)
	if err != nil {
		return deployExposure{lineage: true, imageLineage: true, deployed: true}, err
	}
	return deployExposure{lineage: true, imageLineage: true, images: len(imageIDs), deployed: true, exposed: exposed, truncated: runners.Truncated || unknown}, nil
}

// isSupplyChainPackage reports whether a finding's resource is a bare package
// purl from SBOM/dependency scanning — never itself an asset.Asset row, so the
// normal seed-based reachability path (assessMustFix's asset.Service.Get) can
// never resolve for it (this is the live gap this file exists to close).
func isSupplyChainPackage(f finding.Finding) bool {
	return f.Source == "supply_chain" && f.ResourceType == "package"
}

func isSupplyChainImage(f finding.Finding) bool {
	return f.Source == "supply_chain" && f.ResourceType == "container_image" && f.Type != "coverage"
}

// isMaliciousPackage reports whether a supply-chain finding is a confirmed
// OpenSSF Malicious Packages advisory (MAL-<year>-<n>) rather than an ordinary
// vulnerability — the published artefact IS hostile (credential-stealing
// install hooks, hijacked releases), not merely exploitable if reached.
// Mirrors osv.IsMalicious's prefix check; duplicated rather than imported
// because internal/intel/osv is an HTTP client package with nothing else
// worth pulling into enrich's pure scoring/classification logic. Gated on
// isSupplyChainPackage or isSupplyChainImage so an unrelated CheckID that starts with
// "MAL-" from some other source can never match. Used by both
// assessSupplyChainMustFix (mustfix.go) and CriticalFloor
// (sources_critical_floor.go) — deployment/reachability and score ceilings
// must never apply to this class; see both call sites for why.
func isMaliciousPackage(f finding.Finding) bool {
	return (isSupplyChainPackage(f) || isSupplyChainImage(f)) && strings.HasPrefix(f.CheckID, "MAL-")
}

func uniqueSrcIDs(edges []asset.Edge) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, e := range edges {
		if _, ok := seen[e.SrcID]; ok || e.SrcID == "" {
			continue
		}
		seen[e.SrcID] = struct{}{}
		out = append(out, e.SrcID)
	}
	return out
}

func dstIDsOfType(edges []asset.Edge, edgeType string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, e := range edges {
		if e.EdgeType != edgeType || e.DstID == "" {
			continue
		}
		if _, ok := seen[e.DstID]; ok {
			continue
		}
		seen[e.DstID] = struct{}{}
		out = append(out, e.DstID)
	}
	return out
}
