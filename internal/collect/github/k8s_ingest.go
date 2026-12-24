package github

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
	iacscan "github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	k8sManifestConcurrency = 8   // parallel repos scanned (matches collectIaC)
	k8sManifestMaxFiles    = 300 // per-repo ceiling on YAML files fetched
)

// collectK8sManifests scans each non-archived repo's plain Kubernetes manifests
// and returns declared_k8s_workload assets. Best-effort per
// repo: no default branch, no YAML, no read permission, or a fetch error just
// skips that repo — the K8sManifestOwnership correlate rule later joins these to
// live k8s assets. Emits assets only; no edges (the join needs live inventory).
func (c *Collector) collectK8sManifests(ctx context.Context, baseURL, token string, repos []repo) ([]asset.Asset, []finding.Finding, map[string]iacPosture) {
	sem := make(chan struct{}, k8sManifestConcurrency)
	var mu sync.Mutex
	var all []asset.Asset
	var findings []finding.Finding
	posture := map[string]iacPosture{}
	var wg sync.WaitGroup

	for _, r := range repos {
		if r.Archived || r.DefaultBranch == "" {
			continue
		}
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					repositoryCache(ctx).markIncomplete()
					repositoryCache(ctx).degrade(coverageUnknown, kindK8sWorkload, kindK8sPosture)
					log.FromContext(ctx).Error().Interface("panic", rec).Str("repo", r.FullName).Msg("k8s manifest scan panicked; skipped")
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()

			paths := c.manifestTree(ctx, baseURL, token, r)
			if len(paths) == 0 {
				return
			}
			files := make(map[string]string, len(paths))
			for _, p := range paths {
				content, ok := c.manifestFile(ctx, baseURL, token, r, p)
				if !ok {
					repositoryCache(ctx).degrade(coveragePartial, kindK8sWorkload)
					continue
				}
				files[p] = content
			}
			fs, p := manifestPosture(ctx, r, files)
			decls := iac.ParseK8sManifests(files)
			assets := iac.ProjectDeclaredK8s(decls, r.FullName, time.Now())
			mu.Lock()
			all = append(all, assets...)
			findings = append(findings, fs...)
			posture[r.FullName] = p
			mu.Unlock()
			if len(assets) == 0 {
				return
			}
			log.FromContext(ctx).Info().Int("assets", len(assets)).Str("repo", r.FullName).Msg("k8s manifest ingest: projected declared workloads")
		}()
	}
	wg.Wait()
	return all, findings, posture
}

// manifestPosture runs the live workload and RBAC checks over the objects a
// repository's manifests declare and maps what fires onto IaC findings. A
// templated or undecodable workload leaves the repository's posture
// partial: its findings must not close for the absence of one that could not
// be read.
func manifestPosture(ctx context.Context, r repo, files map[string]string) ([]finding.Finding, iacPosture) {
	declared := iac.ParseK8sPosture(files)
	if declared.Gaps > 0 {
		repositoryCache(ctx).degrade(coveragePartial, kindK8sPosture)
		log.FromContext(ctx).Info().Int("documents", declared.Gaps).Str("repo", r.FullName).
			Msg("k8s manifest posture: templated or undecodable workloads not scanned")
	}
	objs := make([]iacscan.Object, 0, len(declared.Objects))
	for _, o := range declared.Objects {
		objs = append(objs, iacscan.Object{Asset: o.Asset, Key: o.Path + "#" + o.Key, File: o.Path, Line: o.Line})
	}
	p := iacscan.EvaluateObjects(objs)
	now := time.Now()
	out := make([]finding.Finding, 0, len(p.Issues))
	for _, is := range p.Issues {
		out = append(out, iacFinding(r, "kubernetes", is, now))
	}
	return out, newIaCPosture(r, "kubernetes", p.Evaluated, p.Unknown, p.Undecided)
}

// listManifestPaths lists the repo's default-branch tree and returns *.yaml /
// *.yml paths (capped, fixture paths skipped). Mirrors fetchTerraformFiles'
// tree walk (iac.go), sharing successful source reads within a repository.
func (c *Collector) listManifestPaths(ctx context.Context, baseURL, token string, r repo) []string {
	tree, ok := c.repoTree(ctx, baseURL, token, r)
	if !ok || tree.Tree == nil {
		repositoryCache(ctx).degrade(coverageUnknown, kindK8sWorkload)
		return nil
	}
	if tree.Truncated {
		repositoryCache(ctx).degrade(coveragePartial, kindK8sWorkload)
		log.FromContext(ctx).Warn().Str("repo", r.FullName).Msg("k8s manifest: repo tree truncated by GitHub — some YAML not scanned")
	}

	var paths []string
	for _, e := range tree.Tree {
		if len(paths) >= k8sManifestMaxFiles {
			// Deterministic for a tree, like the other per-repository caps.
			repositoryCache(ctx).degrade(coveragePartial, kindK8sWorkload)
			log.FromContext(ctx).Warn().Str("repo", r.FullName).Int("cap", k8sManifestMaxFiles).Msg("k8s manifest: file cap hit — remaining YAML not scanned")
			break
		}
		if e.Type != "blob" {
			continue
		}
		if !strings.HasSuffix(e.Path, ".yaml") && !strings.HasSuffix(e.Path, ".yml") {
			continue
		}
		if isTestFixturePath(e.Path) {
			continue
		}
		paths = append(paths, e.Path)
	}
	return paths
}
