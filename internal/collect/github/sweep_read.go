package github

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// installationReads is what one sweep reads about the installation and every
// repository before their sources: each field is one phase's answer.
type installationReads struct {
	ghas        ghasOutput
	ghasReasons []string
	alertCov    *alertCoverage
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
func (c *Collector) readInstallation(ctx context.Context, phases *sweepPhases, baseURL, jwtToken string, credential installationCredential,
	installationID string, repos []repo, reposPartial bool, cfg map[string]string, priorIDs []string) installationReads {
	token := credential.Token
	out := installationReads{prior: map[string]map[string]string{}, branchProtection: map[string]string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	run := func(name string, fn func(ctx context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			phaseCtx, done := phases.phase(ctx, name)
			defer done()
			defer func() {
				if rec := recover(); rec != nil {
					mu.Lock()
					out.panicked = append(out.panicked, name)
					mu.Unlock()
					log.FromContext(ctx).Error().Interface("panic", rec).Str("phase", name).Msg("github: sweep phase panicked")
				}
			}()
			fn(phaseCtx)
		}()
	}

	// GHAS: code-scanning + secret-scanning alerts become findings that flow
	// through the enrichment → reasoning pipeline. Org-level list endpoints
	// with a per-repo fallback; skipped repos are counted and summarised.
	run("ghas", func(ctx context.Context) {
		findings, closed, reasons, cov := c.collectGHASCovered(ctx, baseURL, token, repos)
		out.ghas, out.ghasReasons, out.alertCov = ghasOutput{findings: findings, closed: closed}, reasons, cov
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
			out.branchProtection = c.collectBranchProtection(ctx, baseURL, token, repos)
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
	// served from its stored derivation without a request of its own.
	run("heads", func(ctx context.Context) {
		out.heads = c.collectRepoHeads(ctx, baseURL, token, repos)
	})
	run("app_inventory", func(ctx context.Context) {
		if c.priorRepoMeta != nil {
			prior, err := c.priorRepoMeta(ctx, priorIDs)
			if err != nil {
				out.priorErr = err
				return
			}
			out.prior = prior
		}
		out.apps = c.collectAppInventory(ctx, baseURL, jwtToken, token, installationID, repos, reposPartial, out.prior[priorIDs[0]])
	})
	run("org_posture", func(ctx context.Context) {
		out.orgs = c.collectOrgPosture(ctx, baseURL, token, credential.Permissions, repos, time.Now())
	})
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
	sbom := func(treeSHAs map[string]string) {
		sbomCtx, done := phases.phase(ctx, "sbom")
		defer done()
		defer func() {
			if rec := recover(); rec != nil {
				out.sbomPanicked = true
				log.FromContext(ctx).Error().Interface("panic", rec).Msg("github: sbom phase panicked")
			}
		}()
		out.pkgAssets, out.pkgEdges, out.sbomCoverage, out.sbomRollup = c.collectPackages(sbomCtx, baseURL, token, repos, cache, treeSHAs)
	}
	sources := func() {
		sourcesCtx, done := phases.phase(ctx, "sources")
		defer done()
		out.sources = c.collectRepositorySources(sourcesCtx, baseURL, token, repos, prior, apps, stateAccountID, cache)
		out.cutPhase = cutInSBOM
		if ctx.Err() != nil {
			out.cutPhase = cutInSources
		}
	}
	// A repository whose head was not read has no tree SHA until its sources
	// list one, and an SBOM read without it can be neither served from the
	// store nor stored. Then the reads wait for the source scan, as they did
	// before heads were read.
	if !headsCoverAll(repos, cache.heads) {
		sources()
		treeSHAs := maps.Clone(out.sources.TreeSHAs)
		maps.Copy(treeSHAs, cache.heads)
		sbom(treeSHAs)
		return out
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sbom(cache.heads)
	}()
	sources()
	wg.Wait()
	return out
}

// headsCoverAll reports whether the heads read answered for every repository
// an SBOM is read for (an empty repository's answer is "", no tree).
func headsCoverAll(repos []repo, heads map[string]string) bool {
	for _, r := range repos {
		if _, read := heads[r.FullName]; !read && !r.Archived && r.DefaultBranch != "" {
			return false
		}
	}
	return true
}
