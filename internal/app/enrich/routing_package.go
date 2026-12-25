package enrich

import (
	"context"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// A supply-chain package finding's resource is a purl: no tag, no defined_in,
// no namespace — so its own owner resolves to nobody and its environment to
// unknown, and every package alert landed on the unowned default with an
// env-scoped channel rejecting it. The package matters where it RUNS, so it
// routes to its runners: the most common owner among the internet-exposed ones
// (they are why it is urgent), else among any. Its environment is where its
// runners run (envOfRunners): an image runner is placed by the workloads that
// run it.

// maxRoutingRunners bounds the exposure probe over a package's runners; a base
// OS package can be installed on every host in the estate.
const maxRoutingRunners = 200

// maxOwnerRunners bounds the owner resolutions per package finding — each one
// is a defined_in read plus a repo read.
const maxOwnerRunners = 5

// maxImageTargets bounds the read of which images a package's workloads run;
// a capped read leaves the environment unknown rather than non-production.
const maxImageTargets = 1000

// RunnerLineage reads what runs a package or an image. asset.Service
// implements it.
type RunnerLineage interface {
	EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error)
	EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]asset.Edge, error)
	ByIDs(ctx context.Context, ids []string) ([]asset.Asset, error)
	LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error)
	LineageTargets(ctx context.Context, ids []string, edgeType string, limit int) ([]asset.Edge, bool, error)
}

// WithPackageRunners routes supply-chain package findings to their runners'
// owner and environment. Without it they keep the purl's own (unowned,
// unknown) routing.
func WithPackageRunners(r RunnerLineage) Option {
	return func(s *Service) { s.runners = r }
}

// packageRouting resolves a package finding's owner and environment from its
// runners. Any failed read is an error — the caller leaves routing unresolved,
// never "unowned".
func (s *Service) packageRouting(ctx context.Context, f finding.Finding) (asset.Ownership, string, error) {
	runIDs, runComplete, err := s.packageSources(ctx, f.ResourceID, "runs_package")
	if err != nil {
		return asset.Ownership{}, "", fmt.Errorf("packageRouting: %w", err)
	}
	depIDs, _, err := s.packageSources(ctx, f.ResourceID, "depends_on")
	if err != nil {
		return asset.Ownership{}, "", fmt.Errorf("packageRouting: %w", err)
	}
	ids := uniqueStrings(append(append([]string{}, runIDs...), depIDs...))
	sort.Strings(ids)
	ids = ids[:min(len(ids), maxRoutingRunners)]
	if len(ids) == 0 {
		return asset.Ownership{Source: asset.OwnerSourceNone}, string(asset.EnvUnknown), nil
	}
	env, err := s.runnersEnvironment(ctx, runIDs, runComplete)
	if err != nil {
		return asset.Ownership{}, "", fmt.Errorf("packageRouting: %w", err)
	}
	exp, err := pageRunners{s.runners}.EdgesOutBatch(ctx, ids, "exposed_to_internet")
	if err != nil {
		return asset.Ownership{}, "", fmt.Errorf("packageRouting: exposure: %w", err)
	}
	exposed := map[string]bool{}
	for _, e := range exp {
		exposed[e.SrcID] = true
	}
	// Exposed runners first, each group in id order, so the pick is stable.
	sort.SliceStable(ids, func(i, j int) bool { return exposed[ids[i]] && !exposed[ids[j]] })
	pick := ids[:min(len(ids), maxOwnerRunners)]
	assets, err := pageRunners{s.runners}.ByIDs(ctx, pick)
	if err != nil {
		return asset.Ownership{}, "", fmt.Errorf("packageRouting: runners: %w", err)
	}
	byID := make(map[string]asset.Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = a
	}

	var exposedRunners, allRunners []runnerRouting
	for _, id := range pick {
		a, ok := byID[id]
		if !ok {
			a = asset.Asset{ID: id} // not in inventory: defined_in may still name it
		}
		o, err := pageOwners{s.owners}.ResolveOwner(ctx, a, s.ownerTagKeys)
		if err != nil {
			return asset.Ownership{}, "", fmt.Errorf("packageRouting: owner of %s: %w", id, err)
		}
		r := runnerRouting{id: id, owner: o}
		allRunners = append(allRunners, r)
		if exposed[id] {
			exposedRunners = append(exposedRunners, r)
		}
	}
	owner, ok := commonOwner(exposedRunners)
	if !ok {
		owner, ok = commonOwner(allRunners)
	}
	if !ok {
		owner = asset.Ownership{Source: asset.OwnerSourceNone}
	}
	return owner, string(env), nil
}

// packageEnvironment is where the package runs: the hosts and images that run
// it (runs_package). A repository that merely depends on it runs nothing, so
// it places nothing. Reads are shared within the page.
func (s *Service) packageEnvironment(ctx context.Context, packageID string) (asset.Environment, error) {
	ids, complete, err := s.packageSources(ctx, packageID, "runs_package")
	if err != nil {
		return "", fmt.Errorf("packageEnvironment: %w", err)
	}
	return s.runnersEnvironment(ctx, ids, complete)
}

// packageSources is the sources of the package's edges of one type, in id
// order, at most maxRoutingRunners; complete is false when the cap cut the
// set. Owner routing and the environment share the one runs_package read.
func (s *Service) packageSources(ctx context.Context, packageID, edgeType string) ([]string, bool, error) {
	edges, err := pageRunners{s.runners}.EdgesInto(ctx, packageID, edgeType)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", edgeType, err)
	}
	ids := uniqueStrings(uniqueSrcIDs(edges))
	sort.Strings(ids)
	complete := len(ids) <= maxRoutingRunners
	return ids[:min(len(ids), maxRoutingRunners)], complete, nil
}

// runnersEnvironment reads the runners and places them (envOfRunners). A
// container_image runner runs where its workloads run, so it also takes their
// environments (runs_image), one batched read for all of them. A runner not in
// inventory is unclassified. Any failed read is an error, never "unknown".
func (s *Service) runnersEnvironment(ctx context.Context, ids []string, complete bool) (asset.Environment, error) {
	if len(ids) == 0 {
		return asset.EnvUnknown, nil
	}
	runners, err := pageRunners{s.runners}.ByIDs(ctx, ids)
	if err != nil {
		return "", fmt.Errorf("runners: %w", err)
	}
	complete = complete && len(runners) == len(ids)
	envs := make([]asset.Environment, 0, len(runners))
	var images []asset.Asset
	for _, a := range runners {
		if a.Type == "container_image" {
			images = append(images, a)
			continue
		}
		envs = append(envs, asset.ClassifyEnvironment(a).Env)
	}
	if len(images) > 0 {
		imgEnvs, imgComplete, err := s.imagesEnvironments(ctx, images)
		if err != nil {
			return "", err
		}
		envs = append(envs, imgEnvs...)
		complete = complete && imgComplete
	}
	return envOfRunners(envs, complete), nil
}

// imagesEnvironments is the environments that place a set of images: those
// of the workloads that run any of them (runs_image), plus an image's own when
// it is production. An image no workload runs places nothing it can vouch
// for: a missing runs_image edge is not evidence of where it runs, and its
// own row usually carries only the registry account's declaration, so it
// counts as unknown unless its own classification is production. complete is
// false when a read was capped or a workload is not in inventory.
func (s *Service) imagesEnvironments(ctx context.Context, images []asset.Asset) ([]asset.Environment, bool, error) {
	ids := make([]string, len(images))
	for i, a := range images {
		ids[i] = a.ID
	}
	edges, truncated, err := pageRunners{s.runners}.LineageSources(ctx, ids, "runs_image", maxRoutingRunners)
	if err != nil {
		return nil, false, fmt.Errorf("image workloads: %w", err)
	}
	workloadIDs := uniqueSrcIDs(edges)
	complete := !truncated
	var envs []asset.Environment
	ran := map[string]bool{}
	if len(workloadIDs) > 0 {
		workloads, err := pageRunners{s.runners}.ByIDs(ctx, workloadIDs)
		if err != nil {
			return nil, false, fmt.Errorf("image workloads: %w", err)
		}
		complete = complete && len(workloads) == len(workloadIDs)
		for _, w := range workloads {
			envs = append(envs, asset.ClassifyEnvironment(w).Env)
		}
		// Which of the images those workloads run: an image none of them runs
		// must still count, or a dev pod on one image would place a package
		// that another, unplaced image also ships.
		run, cut, err := pageRunners{s.runners}.LineageTargets(ctx, workloadIDs, "runs_image", maxImageTargets)
		if err != nil {
			return nil, false, fmt.Errorf("images run: %w", err)
		}
		complete = complete && !cut
		for _, e := range run {
			ran[e.DstID] = true
		}
	}
	for _, a := range images {
		own := asset.ClassifyEnvironment(a).Env
		switch {
		case own == asset.EnvProd:
			envs = append(envs, own)
		case !ran[a.ID]:
			envs = append(envs, asset.EnvUnknown)
		}
	}
	return envs, complete, nil
}

// envOfRunners is the environment a set of runners puts what they run in.
// Production anywhere is production. Otherwise the most production-like, but
// only when every runner was read and classified: a sample, or a runner whose
// environment is unknown, could be the production one, so the answer is then
// unknown rather than a non-production stage nobody established.
func envOfRunners(envs []asset.Environment, complete bool) asset.Environment {
	best, allKnown := asset.EnvUnknown, len(envs) > 0
	for _, e := range envs {
		if e == asset.EnvProd {
			return asset.EnvProd
		}
		if !e.Known() {
			allKnown = false
			continue
		}
		if envRank[e] > envRank[best] {
			best = e
		}
	}
	if !complete || !allKnown {
		return asset.EnvUnknown
	}
	return best
}

type runnerRouting struct {
	id    string
	owner asset.Ownership
}

// commonOwner picks the team owning the most runners (ties by name). The
// result keeps the tier that named it, with the runner in the evidence and
// confidence capped at medium: it is an inference one hop from the resource.
func commonOwner(rs []runnerRouting) (asset.Ownership, bool) {
	counts := map[string]int{}
	first := map[string]runnerRouting{}
	best := ""
	for _, r := range rs {
		if r.owner.Team == "" || r.owner.Unowned() {
			continue
		}
		t := r.owner.Team
		counts[t]++
		if _, ok := first[t]; !ok {
			first[t] = r
		}
		if best == "" || counts[t] > counts[best] || (counts[t] == counts[best] && t < best) {
			best = t
		}
	}
	if best == "" {
		return asset.Ownership{}, false
	}
	r := first[best]
	o := r.owner
	if o.Confidence == asset.OwnerConfidenceHigh {
		o.Confidence = asset.OwnerConfidenceMedium
	}
	o.Evidence = "runner:" + r.id + " " + o.Evidence
	return o, true
}

// envRank orders the non-production stages for routing.
var envRank = map[asset.Environment]int{asset.EnvProd: 3, asset.EnvStaging: 2, asset.EnvDev: 1}

func uniqueStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
