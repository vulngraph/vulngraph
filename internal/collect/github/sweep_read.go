package github

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// installationReads is what one sweep reads about the installation and every
// repository before their sources: each field is one phase's answer.
type installationReads struct {
	ghas       ghasOutput
	ghasCauses partialCauses
	alertCov   *alertCoverage
	// ghasRead is whether the GHAS phase finished before the sweep ended.
	ghasRead bool

	branchProtection map[string]string
	reviews          map[string]asset.ReviewRequirement
	ruleStates       map[string]branchRules
	repoSettings     map[string]map[string]string
	codeowners       map[string]string
	codeownersFile   map[string]string
	contextFiles     map[string]map[string]string
	heads            map[string]string

	prior    map[string]map[string]string
	priorErr error
	apps     appInventory
	orgs     orgPosture

	// panicked names the phases that panicked; their fields are not answers.
	panicked []string
}

// readInstallation runs the phases that read the installation and its
// repositories' settings. They are independent of one another (but for the
// review rules, which need branch protection, and the App inventory, which
// needs the stored visibility), and each spends its time waiting on GitHub,
// so they run at once: the token's request slots and pace (ratelimit.go)
// bound what they send together. Run one after another they took half of a
// large installation's collection budget before the first repository source
// was read.
//
// repos are the repositories this part reads; all is every one the
// installation lists, for the App inventory (each repository's coverage
// stamp needs it) and, in the installation's part (installation), the org
// posture.
func (c *Collector) readInstallation(ctx context.Context, phases *sweepPhases, baseURL, jwtToken string, credential installationCredential,
	installationID string, repos, all []repo, installation, reposPartial bool, cfg map[string]string, priorIDs []string) installationReads {
	token := credential.Token
	out := installationReads{prior: map[string]map[string]string{}, branchProtection: map[string]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	run := func(name string, fn func(ctx context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					mu.Lock()
					out.panicked = append(out.panicked, name)
					mu.Unlock()
					log.FromContext(ctx).Error().Interface("panic", rec).Str("phase", name).Msg("github: sweep phase panicked")
				}
			}()
			phaseCtx, done := phases.phase(ctx, name)
			defer done()
			fn(phaseCtx)
		}()
	}

	// GHAS: code-scanning + secret-scanning alerts become findings that flow
	// through the enrichment → reasoning pipeline. Org-level list endpoints
	// with a per-repo fallback; skipped repos are counted and summarised.
	run("ghas", func(ctx context.Context) {
		findings, closed, causes, cov := c.collectGHASCovered(ctx, baseURL, token, repos)
		out.ghas, out.ghasCauses, out.alertCov = ghasOutput{findings: findings, closed: closed}, causes, cov
		out.ghasRead = ctx.Err() == nil
	})
	// Branch protection, then whether the branch needs an approving review by
	// people (ADR 107). Without Administration: read a silent null is
	// indistinguishable from "no protection", and only the 50-repo floor would
	// catch it; so nothing is asked, and every repo's protection and rules stay
	// unknown. The two come from queries a few seconds apart; a change between
	// them is accepted and corrected on the next sweep.
	run("branch_rules", func(ctx context.Context) {
		if canReadBranchRules(credential.Permissions) {
			out.branchProtection = c.collectBranchProtection(ctx, baseURL, token, repos, true)
		} else {
			log.FromContext(ctx).Warn().Msg("github: the installation token lacks administration:read; branch protection, rulesets and review rules are unknown on every repo")
		}
		out.reviews, out.ruleStates = c.collectReviewRequirements(ctx, baseURL, token, repos, out.branchProtection)
	})
	// Repo settings: Dependabot alerts, security policy, deploy keys and, unless
	// the connector turns it off, secret scanning (one request per repo). All
	// need Administration: read; without it nothing is asked.
	if canReadBranchRules(credential.Permissions) {
		run("repo_settings", func(ctx context.Context) {
			out.repoSettings = c.collectRepoSettings(ctx, baseURL, token, repos, !repoSettingsOff(cfg))
		})
	}
	// CODEOWNERS: stamped on each repo asset so owner resolution can route a
	// resource declared in this repo to the team owning the declaring file.
	run("codeowners", func(ctx context.Context) {
		out.codeowners, out.codeownersFile = c.collectCodeowners(ctx, baseURL, token, repos)
	})
	// .vulngraph/context.yaml: what each repo says about itself, read from its
	// default branch and turned into claims by the note domain.
	run("context_files", func(ctx context.Context) {
		out.contextFiles = c.collectContextFiles(ctx, baseURL, token, repos)
	})
	// The tree each default branch points at, so an unchanged repository is
	// served from its stored derivation without a request of its own. With
	// no store there is nothing to serve, so nothing is asked.
	if (derivationCache{store: c.derivations, connectorID: cfg[collect.ConnectorIDConfigKey]}).enabled() {
		run("heads", func(ctx context.Context) {
			out.heads = c.collectRepoHeads(ctx, baseURL, token, repos)
		})
	}
	run("app_inventory", func(ctx context.Context) {
		if c.priorRepoMeta != nil {
			prior, err := c.priorRepoMeta(ctx, priorIDs)
			if err != nil {
				out.priorErr = err
				return
			}
			out.prior = prior
		}
		out.apps = c.collectAppInventory(ctx, baseURL, jwtToken, token, installationID, all, reposPartial, out.prior[priorIDs[0]], credential.Permissions)
	})
	if installation {
		run("org_posture", func(ctx context.Context) {
			out.orgs = c.collectOrgPosture(ctx, baseURL, token, credential.Permissions, all, time.Now())
		})
	}
	wg.Wait()
	return out
}

// repositoryReads is what the source scan and the SBOM reads returned.
type repositoryReads struct {
	sources      repositorySources
	pkgAssets    []asset.Asset
	pkgEdges     []asset.Edge
	sbomCoverage map[string]string
	sbomRollup   sbomRollup
	// cutPhase is where the sweep was when its context ended.
	cutPhase string
	// sourcesCut is whether the source scan stopped at the time held back for
	// the SBOM reads after it (sbomReserve): the sweep is cut there exactly as
	// if its own deadline had ended it.
	sourcesCut bool
	// sbomPanicked is whether the SBOM phase panicked as a whole.
	sbomPanicked bool
}

// readRepositories runs the source scan and the SBOM reads side by side. An
// SBOM read is mostly GitHub building the report, and the heads phase has
// already named each repository's tree, so the reads need not wait for the
// source scan; run after it, they were the phase every sweep that ran out of
// time never reached.
func (c *Collector) readRepositories(ctx context.Context, phases *sweepPhases, baseURL, token string, repos []repo, prior map[string]map[string]string,
	apps appInventory, stateAccountID string, cache derivationCache) repositoryReads {
	var out repositoryReads
	// Without a store an SBOM needs no tree SHA; with one, a repository whose
	// head was not read has none until its sources list one, and its SBOM can
	// be neither served from the store nor stored before. So the SBOMs of the
	// repositories with a head (all of them, without a store) are read beside
	// the source scan, and the rest after it, within one read budget.
	beside, after := splitByHead(repos, cache)
	var besideReads repositoryReads
	planned, rateLimited := 0, false
	sbom := func(into *repositoryReads, subset []repo, treeSHAs map[string]string, budget int) {
		sbomCtx, done := phases.phase(ctx, "sbom")
		defer done()
		defer func() {
			if rec := recover(); rec != nil {
				into.sbomPanicked = true
				log.FromContext(ctx).Error().Interface("panic", rec).Msg("github: sbom phase panicked")
			}
		}()
		var n int
		var limited bool
		into.pkgAssets, into.pkgEdges, into.sbomCoverage, into.sbomRollup, n, limited = c.readPackages(sbomCtx, baseURL, token, subset, cache, treeSHAs, budget)
		planned += n
		rateLimited = rateLimited || limited
	}
	var wg sync.WaitGroup
	if len(beside) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					besideReads.sbomPanicked = true
					log.FromContext(ctx).Error().Interface("panic", rec).Msg("github: sbom read beside the source scan panicked")
				}
			}()
			sbom(&besideReads, beside, cache.heads, sbomMaxReadsPerSweep)
		}()
	}
	func() {
		sourcesCtx, done := phases.phase(ctx, "sources")
		defer done()
		// The SBOMs read after the scan get their own share of the sweep: a
		// scan that ran to the deadline left them none, every sweep.
		stopAt := sbomReserve
		if c.sourcesStop != nil {
			stopAt = c.sourcesStop
		}
		if stop, ok := stopAt(ctx, time.Now()); ok && len(after) > 0 {
			var cancel context.CancelFunc
			sourcesCtx, cancel = context.WithDeadline(sourcesCtx, stop)
			defer cancel()
		}
		out.sources = c.collectRepositorySources(sourcesCtx, baseURL, token, repos, prior, apps, stateAccountID, cache)
		out.cutPhase = cutInSBOM
		if ctx.Err() != nil {
			out.cutPhase = cutInSources
		} else if sourcesCtx.Err() != nil {
			out.cutPhase, out.sourcesCut = cutAtSBOMReserve, true
		}
	}()
	wg.Wait()
	out.pkgAssets, out.pkgEdges, out.sbomCoverage, out.sbomRollup, out.sbomPanicked =
		besideReads.pkgAssets, besideReads.pkgEdges, besideReads.sbomCoverage, besideReads.sbomRollup, besideReads.sbomPanicked
	if len(after) > 0 && rateLimited {
		// GitHub rate limited the first pass: the second would only ask
		// again. Its repositories are deferred, their SBOMs unknown.
		mergePackages(&out, deferredPackages(after))
	} else if len(after) > 0 {
		treeSHAs := maps.Clone(out.sources.TreeSHAs)
		maps.Copy(treeSHAs, cache.heads)
		var afterReads repositoryReads
		sbom(&afterReads, after, treeSHAs, max(sbomMaxReadsPerSweep-planned, 0))
		mergePackages(&out, afterReads)
	}
	if out.sbomCoverage == nil {
		out.sbomCoverage = map[string]string{}
	}
	return out
}

// splitByHead splits repos into those whose SBOM can be read before the
// source scan has listed their trees (every one without a store, else those
// the heads read answered for, an empty repository's answer being "") and
// the rest.
func splitByHead(repos []repo, cache derivationCache) (beside, after []repo) {
	for _, r := range repos {
		if _, read := cache.heads[r.FullName]; !cache.enabled() || read || r.Archived || r.DefaultBranch == "" {
			beside = append(beside, r)
		} else {
			after = append(after, r)
		}
	}
	return beside, after
}

// deferredPackages is a pass that read none of repos: each is counted
// deferred and reports sbom_coverage unknown.
func deferredPackages(repos []repo) repositoryReads {
	out := repositoryReads{sbomCoverage: make(map[string]string, len(repos))}
	for _, r := range repos {
		out.sbomCoverage[r.FullName] = coverageUnknown
		out.sbomRollup.add(sbomSkipped)
	}
	return out
}

// mergePackages adds a second pass's SBOM reads to out: packages once per
// purl, every edge, each repository's coverage, and the outcome counts.
func mergePackages(out *repositoryReads, more repositoryReads) {
	byPurl := make(map[string]asset.Asset, len(out.pkgAssets)+len(more.pkgAssets))
	for _, a := range append(out.pkgAssets, more.pkgAssets...) {
		if _, seen := byPurl[a.ID]; !seen {
			byPurl[a.ID] = a
		}
	}
	if out.sbomCoverage == nil {
		out.sbomCoverage = map[string]string{}
	}
	maps.Copy(out.sbomCoverage, more.sbomCoverage)
	r := &out.sbomRollup
	m := more.sbomRollup
	r.read, r.rateLimited, r.notEnabled, r.failed, r.skipped = r.read+m.read, r.rateLimited+m.rateLimited, r.notEnabled+m.notEnabled, r.failed+m.failed, r.skipped+m.skipped
	out.pkgAssets, out.pkgEdges, out.sbomCoverage, _ = finishPackages(byPurl, append(out.pkgEdges, more.pkgEdges...), out.sbomCoverage, out.sbomRollup)
	out.sbomPanicked = out.sbomPanicked || more.sbomPanicked
}
