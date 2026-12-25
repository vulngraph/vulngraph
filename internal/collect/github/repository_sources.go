package github

import (
	"context"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type repositorySources struct {
	Assets    []asset.Asset
	Findings  []finding.Finding
	Workflows workflowInventory
	Failed    bool
	// Read names the repositories whose source scan finished before ctx
	// ended. A repository the end cut is not here, and none of its rows are
	// kept: what it read is incomplete in a way its coverage cannot name.
	Read map[string]bool
	// TreeSHAs is the default-branch tree SHA each repository's reads saw this
	// sync. A repository is absent when no tree was read or two reads disagreed.
	TreeSHAs map[string]string
	// Coverage is each repository's coverage per declared kind. A repository
	// is absent when its sources were never reached.
	Coverage map[string]map[string]string
	// IaCPosture is each scanned repository's IaC posture counts.
	IaCPosture map[string]iacPosture
}

// Finish the source readers for each repository before releasing its raw read
// cache. Eight admitted repositories bound retained data independently of the
// total repository count. Existing readers keep their parsing/error semantics.
func (c *Collector) collectRepositorySources(ctx context.Context, baseURL, token string, repos []repo, prior map[string]map[string]string, apps appInventory, stateAccountID string, cache derivationCache) repositorySources {
	out := repositorySources{Workflows: workflowInventory{Metadata: map[string]map[string]string{}, Complete: true, Retirable: map[string]bool{}}, TreeSHAs: map[string]string{}, Read: map[string]bool{}, Coverage: map[string]map[string]string{}, IaCPosture: map[string]iacPosture{}}
	index := newAppScopeIndex(apps.Snapshot, repos)
	sem := make(chan struct{}, max(c.sourceScanConcurrency, 1))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, r := range repos {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			out.Workflows.Complete = false
			return out
		}
		wg.Add(1)
		go func(r repo) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					mu.Lock()
					out.Failed = true
					mu.Unlock()
					log.FromContext(ctx).Error().Interface("panic", rec).Msg("repository source scan failed")
				}
			}()
			repoCtx, reads := withRepositoryReadCache(ctx)
			defer reads.close()
			assets, findings, workflows, coverage, posture := c.repositorySourcesFor(repoCtx, baseURL, token, r, prior, index, stateAccountID, cache)
			treeSHA, _ := reads.observed()
			mu.Lock()
			defer mu.Unlock()
			if ctx.Err() != nil {
				out.Workflows.Complete = false
				return
			}
			out.Read[r.FullName] = true
			out.Coverage[r.FullName] = coverage
			out.IaCPosture[r.FullName] = posture
			out.Assets = append(out.Assets, assets...)
			out.Findings = append(out.Findings, findings...)
			out.Workflows.Assets = append(out.Workflows.Assets, workflows.Assets...)
			out.Workflows.Edges = append(out.Workflows.Edges, workflows.Edges...)
			out.Workflows.Findings = append(out.Workflows.Findings, workflows.Findings...)
			out.Workflows.Metadata[r.FullName] = workflows.Metadata[r.FullName]
			out.Workflows.Retirable[r.FullName] = workflows.Retirable[r.FullName]
			out.Workflows.Complete = out.Workflows.Complete && workflows.Complete
			if treeSHA != "" {
				out.TreeSHAs[r.FullName] = treeSHA
			}
		}(r)
	}
	wg.Wait()
	log.FromContext(ctx).Info().Int("repos", len(repos)).Int("source_assets", len(out.Assets)).
		Int("workflow_assets", len(out.Workflows.Assets)).Msg("repository source ingest complete")
	return out
}

// repositorySourcesFor returns one repository's source-derived rows. When the
// store holds the derivation of the tree the default branch points at now, the
// rows come from it and no file is fetched; otherwise every reader runs and,
// only if all of them completed, the result is stored for the next sync.
//
// The map is the repository's coverage per declared kind. A stored derivation
// carries the coverage of the read that produced it, so re-emitted rows prove
// exactly what that read proved about the same tree.
func (c *Collector) repositorySourcesFor(ctx context.Context, baseURL, token string, r repo, prior map[string]map[string]string, index appScopeIndex, stateAccountID string, cache derivationCache) ([]asset.Asset, []finding.Finding, workflowInventory, map[string]string, iacPosture) {
	tfState := tfStateEnabled(c.tfStateObj, c.tfStateBucketAcct, c.tfStateConn, stateAccountID)
	if cache.enabled() && !r.Archived && r.DefaultBranch != "" {
		// The heads read of this sweep names the tree without a request of
		// this repository's own; only a repository without one lists its tree
		// to learn it.
		treeSHA := cache.heads[r.FullName]
		if treeSHA == "" {
			if tree, ok := c.repoTree(ctx, baseURL, token, r); ok && !tree.Truncated {
				treeSHA = tree.SHA
			}
		}
		var stored sourceDerivation
		if treeSHA != "" && cache.load(ctx, r, derivationSources, treeSHA, 0, &stored) && (stored.TFStateKnown || !tfState) {
			repositoryCache(ctx).observeTree(treeSHA)
			assets, findings, workflows, stateCoverage := c.storedRepositorySources(ctx, baseURL, r, stored, index, stateAccountID)
			return assets, findings, workflows, declaredCoverage(r, stored.Coverage, stateCoverage), stored.IaCPosture
		}
	}

	c.prefetchSources(ctx, baseURL, token, r)
	one := []repo{r}
	iacFindings, posture := c.collectIaC(ctx, baseURL, token, one)
	derived := sourceDerivation{Findings: iacFindings, IaCPosture: posture[r.FullName]}
	k8sAssets, k8sFindings, k8sPosture := c.collectK8sManifests(ctx, baseURL, token, one)
	derived.Assets = k8sAssets
	derived.Findings = append(derived.Findings, k8sFindings...)
	derived.IaCPosture = derived.IaCPosture.add(k8sPosture[r.FullName])
	workflows := c.collectWorkflowVisibilityIndexed(ctx, baseURL, token, one, prior, index)
	harvestAssets, dockerFindings := c.collectRepoHarvest(ctx, baseURL, token, one)
	derived.Assets = append(derived.Assets, harvestAssets...)
	derived.Findings = append(derived.Findings, dockerFindings...)
	stateAssets, stateFindings, stateCoverage := tfStateFromInputs(ctx, one, func(r repo) tfStateInputs {
		derived.TFState = parseTFStateInputs(c.tfStateFiles(ctx, baseURL, token, r))
		derived.TFStateKnown = true
		return derived.TFState
	}, c.tfStateObj, c.tfStateBucketAcct, c.tfStateConn, stateAccountID)

	derived.Coverage = repositoryCache(ctx).coverage()
	if treeSHA, complete := repositoryCache(ctx).observed(); complete && workflows.Complete && ctx.Err() == nil {
		derived.Workflows = workflows.Snapshots[r.FullName].Workflows
		storeDerivation(ctx, cache, r, derivationSources, treeSHA, withoutObservationTimes(derived))
	}
	coverage := declaredCoverage(r, derived.Coverage, stateCoverageFor(stateCoverage, r))
	return append(derived.Assets, stateAssets...), append(derived.Findings, stateFindings...), workflows, coverage, derived.IaCPosture
}

// stateCoverageFor is one repository's Terraform state coverage. No entry
// means its state was not read at all.
func stateCoverageFor(coverage map[string]string, r repo) string {
	if v, ok := coverage[r.FullName]; ok {
		return v
	}
	return coverageUnknown
}

// storedRepositorySources re-emits the rows of an unchanged tree, stamped as
// observed now the way a fresh read stamps them.
func (c *Collector) storedRepositorySources(ctx context.Context, baseURL string, r repo, stored sourceDerivation, index appScopeIndex, stateAccountID string) ([]asset.Asset, []finding.Finding, workflowInventory, string) {
	now := time.Now()
	for i := range stored.Assets {
		stored.Assets[i].DiscoveredAt, stored.Assets[i].LastSeen = now, now
	}
	for i := range stored.Findings {
		stored.Findings[i].DetectedAt = now
	}
	workflows := repoWorkflowInventory(baseURL, r, workflowSnapshot{Workflows: stored.Workflows, Coverage: "complete"}, index)
	stateAssets, stateFindings, stateCoverage := tfStateFromInputs(ctx, []repo{r}, func(repo) tfStateInputs { return stored.TFState },
		c.tfStateObj, c.tfStateBucketAcct, c.tfStateConn, stateAccountID)
	return append(stored.Assets, stateAssets...), append(stored.Findings, stateFindings...), workflows, stateCoverageFor(stateCoverage, r)
}
