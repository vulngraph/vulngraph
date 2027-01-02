package github

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/pkgversion"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// sbomConcurrency bounds concurrent report jobs. A report is mostly waiting
// for GitHub to build it, so the reads run beside the source scan; the token's
// request slots and pace (ratelimit.go) bound what they send.
const sbomConcurrency = 4

// purlEcosystems maps a purl type to the OSV ecosystem name. A purl
// type not listed here has no OSV feed coverage and is skipped.
var purlEcosystems = map[string]string{
	"npm":           "npm",
	"pypi":          "PyPI",
	"golang":        "Go",
	"maven":         "Maven",
	"cargo":         "crates.io",
	"composer":      "Packagist",
	"gem":           "RubyGems",
	"nuget":         "NuGet",
	"pub":           "Pub",
	"hex":           "Hex",
	"githubactions": "GitHub Actions",
}

// pkgCoords are the canonical coordinates of one dependency. Ecosystem and Name
// follow OSV conventions (e.g. Maven "group:artifact") so the intel feed can
// query them without translation.
type pkgCoords struct {
	Ecosystem string
	Name      string
	Version   string
	Purl      string
}

// collectPackages fetches the dependency-graph SBOM of non-archived repos
// (bounded fan-out) and returns one "package" asset per distinct dependency
// plus a repo→package "depends_on" edge per occurrence. A repo whose SBOM is
// not read this sweep (over the read budget, in retry delay, rate limited,
// dependency graph disabled, failed) is counted in the rollup and keeps
// sbom_coverage "unknown" — package inventory degrades and coverage remains
// unknown. The caller marks the result partial so absence cannot reconcile
// previously observed packages.
//
// A repository whose tree SHA (treeSHAs) has a stored SBOM derivation is not
// fetched: its stored packages are used as if just read. Of the others, the
// ones attempted longest ago go first, at most sbomMaxReadsPerSweep, and each
// starts only while sbomReadAllowed: the sweep has the time to finish it and
// the token's REST budget keeps its floor. Once GitHub rate limits a read the
// rest of the sweep's reads are not attempted. Without a store there is no
// memory to rotate by, so every repository is fetched.
func (c *Collector) collectPackages(ctx context.Context, baseURL, token string, repos []repo, cache derivationCache, treeSHAs map[string]string) ([]asset.Asset, []asset.Edge, map[string]string, sbomRollup) {
	assets, edges, coverage, rollup, _, _ := c.readPackages(ctx, baseURL, token, repos, cache, treeSHAs, sbomMaxReadsPerSweep)
	return assets, edges, coverage, rollup
}

// readPackages is collectPackages asking GitHub for at most readBudget SBOMs
// (with a store), so a sweep that reads its repositories in two passes keeps
// one bound across both. It also returns how many reads it planned and
// whether GitHub rate limited one, which stops the second pass too.
func (c *Collector) readPackages(ctx context.Context, baseURL, token string, repos []repo, cache derivationCache, treeSHAs map[string]string, readBudget int) ([]asset.Asset, []asset.Edge, map[string]string, sbomRollup, int, bool) {
	logger := log.FromContext(ctx)
	now := time.Now()
	coverage := make(map[string]string, len(repos))
	for _, r := range repos {
		coverage[r.FullName] = "unknown"
		if r.Archived {
			coverage[r.FullName] = "not_collected_archived"
		}
	}

	var (
		mu     sync.Mutex
		rollup sbomRollup
		byPurl = map[string]asset.Asset{}
		edges  []asset.Edge
		wg     sync.WaitGroup
		sem    = make(chan struct{}, sbomConcurrency)
	)
	record := func(r repo, pkgs []pkgCoords) {
		mu.Lock()
		defer mu.Unlock()
		rollup.add(sbomRead)
		coverage[r.FullName] = "complete"
		for _, p := range pkgs {
			if _, seen := byPurl[p.Purl]; !seen {
				byPurl[p.Purl] = asset.Asset{
					ID:       p.Purl,
					Name:     p.Name,
					Type:     "package",
					Provider: asset.ProviderGitHub,
					Region:   "global",
					Metadata: map[string]string{
						"ecosystem": p.Ecosystem,
						"package":   p.Name,
						"version":   p.Version,
					},
					DiscoveredAt: now,
					LastSeen:     now,
				}
			}
			edges = append(edges, asset.Edge{
				SrcID: r.FullName, SrcType: "github_repo",
				DstID: p.Purl, DstType: "package",
				EdgeType: "depends_on",
			})
		}
	}
	count := func(o sbomOutcome, n int) {
		mu.Lock()
		defer mu.Unlock()
		for range n {
			rollup.add(o)
		}
	}

	markNotEnabled := func(r repo) {
		mu.Lock()
		defer mu.Unlock()
		rollup.add(sbomNotEnabled)
		coverage[r.FullName] = coverageNotEnabled
	}

	var candidates []sbomCandidate
	for _, r := range repos {
		if r.Archived {
			continue
		}
		if ctx.Err() != nil {
			// The sweep ended: what is left is unread, and asking the store
			// about it would only fail.
			count(sbomSkipped, 1)
			continue
		}
		var pkgs []pkgCoords
		if cache.load(ctx, r, derivationSBOM, treeSHAs[r.FullName], sbomMaxAgeFor(r), &pkgs) {
			record(r, pkgs)
			continue
		}
		st := cache.sbomState(ctx, r)
		if now.Before(st.Until) {
			if st.NotEnabled {
				markNotEnabled(r)
			} else {
				count(sbomBackoff, 1)
			}
			continue
		}
		candidates = append(candidates, sbomCandidate{repo: r, lastAttempt: st.At})
	}
	budget := len(candidates)
	if cache.enabled() {
		budget = readBudget
	}
	toRead, deferred := planSBOMReads(candidates, budget)
	count(sbomSkipped, len(deferred))

	var rateLimited atomic.Bool
dispatch:
	for i, r := range toRead {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			count(sbomSkipped, len(toRead)-i)
			break dispatch
		}
		if cache.enabled() && !sbomReadAllowed(ctx, token, i) {
			<-sem
			count(sbomSkipped, len(toRead)-i)
			break dispatch
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error().Any("panic", rec).Str("repo", r.FullName).
						Msg("sbom collection panicked; repo skipped")
					count(sbomFailed, 1)
				}
			}()
			if rateLimited.Load() {
				count(sbomSkipped, 1)
				return
			}

			pkgs, err := c.fetchSBOM(ctx, baseURL, token, r.FullName)
			if err != nil && ctx.Err() != nil {
				// The sweep's deadline cut the read off: not a failure, and
				// not one to back off from.
				count(sbomSkipped, 1)
				return
			}
			if err != nil {
				outcome := classifySBOMErr(err)
				switch outcome {
				case sbomRateLimited:
					rateLimited.Store(true)
				case sbomNotEnabled:
					cache.putSBOMState(ctx, r, sbomState{At: time.Now(), Until: time.Now().Add(sbomBackoffNotEnabled), NotEnabled: true})
					markNotEnabled(r)
					return
				default:
					logger.Warn().Err(err).Str("repo", r.FullName).Msg("sbom unavailable; repo skipped")
					cache.putSBOMState(ctx, r, sbomState{At: time.Now(), Until: time.Now().Add(sbomBackoffFailed)})
				}
				count(outcome, 1)
				return
			}
			if sbomSettled(r, time.Now()) {
				storeDerivation(ctx, cache, r, derivationSBOM, treeSHAs[r.FullName], pkgs)
			}
			cache.putSBOMState(ctx, r, sbomState{At: time.Now()})
			record(r, pkgs)
		}()
	}
	wg.Wait()
	assets, sorted, coverage, rollup := finishPackages(byPurl, edges, coverage, rollup)
	return assets, sorted, coverage, rollup, len(toRead), rateLimited.Load()
}

// finishPackages returns the collected rows in a stable order. Map iteration
// order is random; sorted output keeps ingest batches (and tests) deterministic.
func finishPackages(byPurl map[string]asset.Asset, edges []asset.Edge, coverage map[string]string, rollup sbomRollup) ([]asset.Asset, []asset.Edge, map[string]string, sbomRollup) {
	assets := make([]asset.Asset, 0, len(byPurl))
	for _, a := range byPurl {
		assets = append(assets, a)
	}
	sort.Slice(assets, func(i, j int) bool { return assets[i].ID < assets[j].ID })
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].SrcID != edges[j].SrcID {
			return edges[i].SrcID < edges[j].SrcID
		}
		return edges[i].DstID < edges[j].DstID
	})
	return assets, edges, coverage, rollup
}

// fetchSBOM downloads one repo's SPDX SBOM and returns the dependencies that
// carry a purl in an OSV-covered ecosystem.
func (c *Collector) fetchSBOM(ctx context.Context, baseURL, token, fullName string) ([]pkgCoords, error) {
	body, err := c.fetchSBOMReport(ctx, baseURL, token, fullName)
	if err != nil {
		return nil, fmt.Errorf("fetchSBOM: %w", err)
	}

	var out []pkgCoords
	for _, p := range body.Packages {
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType != "purl" {
				continue
			}
			if coords, ok := parsePurl(ref.ReferenceLocator); ok {
				out = append(out, coords)
			}
			break // at most one purl per package
		}
	}
	return out, nil
}

// parsePurl extracts OSV-convention coordinates from a package URL
// (pkg:type/namespace/name@version). It reports ok=false for purls without a
// version or in ecosystems OSV does not cover.
func parsePurl(purl string) (pkgCoords, bool) {
	rest, found := strings.CutPrefix(purl, "pkg:")
	if !found {
		return pkgCoords{}, false
	}
	// Qualifiers and subpath are irrelevant to identity.
	rest, _, _ = strings.Cut(rest, "?")
	rest, _, _ = strings.Cut(rest, "#")

	at := strings.LastIndex(rest, "@")
	if at <= 0 || at == len(rest)-1 {
		return pkgCoords{}, false
	}
	path, version := rest[:at], rest[at+1:]

	typ, name, found := strings.Cut(path, "/")
	if !found || name == "" {
		return pkgCoords{}, false
	}
	eco, ok := purlEcosystems[strings.ToLower(typ)]
	if !ok {
		return pkgCoords{}, false
	}
	version, err := pkgversion.Decode(version)
	if err != nil || !pkgversion.IsExact(eco, version) {
		return pkgCoords{}, false
	}

	segs := strings.Split(name, "/")
	for i, s := range segs {
		if dec, err := url.PathUnescape(s); err == nil {
			segs[i] = dec
		}
	}
	// OSV names Maven packages "group:artifact"; every other ecosystem keeps the
	// purl path form (e.g. npm "@scope/name", Go "github.com/org/mod").
	sep := "/"
	if eco == "Maven" {
		sep = ":"
	}
	canonical := strings.Join(segs, sep)

	return pkgCoords{
		Ecosystem: eco,
		Name:      canonical,
		Version:   version,
		Purl:      "pkg:" + strings.ToLower(typ) + "/" + strings.Join(segs, "/") + "@" + goCanonicalVersion(eco, version),
	}, true
}

// goCanonicalVersion restores the leading "v" on Go module versions in the PURL,
// which is the package node's graph id.
//
// GitHub's dependency graph inconsistently emits Go module versions with and
// without the "v" prefix, while the image scanner (reading go.mod/buildinfo)
// only ever emits the v-prefixed form; without canonicalizing, the same module
// forks into two package nodes and image findings can't match their repo SBOM.
//
// Only the PURL is canonicalised, not the reported Version — Version feeds the
// OSV query, and OSV accepts both spellings, so rewriting it would just change
// what we report without fixing anything.
//
// Re-keying is self-healing: depends_on edges are re-derived from the SBOM
// every sweep, so they re-point within one cycle, and superseded package rows
// age out under the assets TTL.
func goCanonicalVersion(eco, version string) string {
	if eco != "Go" || version == "" || version[0] == 'v' {
		return version
	}
	// Only a version that actually starts with a digit is a semver missing its
	// prefix; anything else (a commit sha, "latest", a build id) is not a Go
	// module version and must pass through untouched.
	if version[0] < '0' || version[0] > '9' {
		return version
	}
	return "v" + version
}
