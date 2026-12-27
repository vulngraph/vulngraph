package osv

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// maxPartAdvisories bounds one QueryEach part by distinct advisories. An
	// Ubuntu kernel source names ~10.5k, and the kernels of a fleet share
	// nearly all of them (linux and linux-aws on 22.04 share 10,132), so a
	// fleet's kernels fit one part and each kernel advisory is fetched once.
	// Trimmed (keepAffected), a kernel record keeps the entries of the pass's
	// kernels, ~30 KB decoded, so a full part is ~400 MB at worst; most
	// advisories keep one entry and are a few KB.
	maxPartAdvisories = 12000
	// maxCacheBytes bounds the trimmed advisories kept for a later part that
	// asks for them again (an advisory naming packages that sorted apart).
	maxCacheBytes = 128 << 20
)

// Query is QueryEach's parts merged into one answer, for a caller asking about
// a bounded package set (one image's packages). A whole-inventory pass uses
// QueryEach, so it never holds every advisory at once.
func (c *Client) Query(ctx context.Context, pkgs []Package) (result map[Package][]Vuln, incomplete map[Package]bool, err error) {
	result, incomplete = map[Package][]Vuln{}, map[Package]bool{}
	err = c.QueryEach(ctx, pkgs, func(part Part) error {
		maps.Copy(result, part.Affected)
		maps.Copy(incomplete, part.Incomplete)
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("Query: %w", err)
	}
	return result, incomplete, nil
}

// Part is one bounded part of a QueryEach answer. Every package QueryEach was
// asked about is in exactly one part's Packages.
type Part struct {
	Packages []Package
	// Affected holds the advisories affecting each of Packages.
	Affected map[Package][]Vuln
	// Incomplete lists the packages of Packages for which at least one
	// advisory ID failed to hydrate: their Affected slice is a LOWER BOUND, not
	// authoritative, so a caller must not infer "advisory withdrawn" from an
	// absent entry (see the OSV reconcile in internal/jobs/osv.go). A package
	// whose ecosystem OSV does not serve is never sent — one such query fails
	// the whole batch — and is reported incomplete with no advisories:
	// unqueried, not clean.
	Incomplete map[Package]bool
}

// pass is one QueryEach call's state: the advisory ids of every package, who
// asks for each id across the whole pass, and the last part that needs it.
type pass struct {
	pkgs       []Package
	idsByPkg   map[Package][]string
	askers     map[string][]int32 // id → indices into pkgs
	lastPart   map[string]int
	incomplete map[Package]bool
	cache      advisoryCache

	fetched, failed, cached int
}

// askersOf is every package of the pass that names id.
func (ps *pass) askersOf(id string) []Package {
	out := make([]Package, len(ps.askers[id]))
	for i, idx := range ps.askers[id] {
		out[i] = ps.pkgs[idx]
	}
	return out
}

// QueryEach resolves the advisories affecting each package and hands them to
// fn one part at a time. It batch-queries for advisory IDs (chunked,
// paginated), then splits the packages, sorted by name, into parts of at most
// c.partAdvisories distinct advisories, so packages sharing advisories (a
// fleet's kernels) share a part. Per part it hydrates each advisory once with
// bounded fan-out, keeping only the affected[] entries the pass's packages
// read (keepAffected), hands the part to fn and drops it. An advisory a later
// part needs again is kept, trimmed, within c.cacheBytes.
//
// A single advisory failing to hydrate is logged and skipped — the feed
// degrades rather than losing the whole refresh — but its packages are
// reported incomplete. QueryEach errors when every fetch of the pass failed,
// when ctx ends, or when fn errors; parts already handed to fn stay handed on.
func (c *Client) QueryEach(ctx context.Context, pkgs []Package, fn func(Part) error) error {
	sorted := slices.Clone(pkgs)
	slices.SortFunc(sorted, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Version, b.Version))
	})
	sorted = slices.Compact(sorted)

	ps := &pass{pkgs: sorted, incomplete: map[Package]bool{}, askers: map[string][]int32{}, lastPart: map[string]int{},
		cache: advisoryCache{max: c.cacheBytes, held: map[string]cachedVuln{}}}
	queryable := make([]Package, 0, len(sorted))
	for _, p := range sorted {
		if Supported(p.Ecosystem) {
			queryable = append(queryable, p)
		} else {
			ps.incomplete[p] = true
		}
	}
	if skipped := len(sorted) - len(queryable); skipped > 0 {
		log.FromContext(ctx).Warn().Int("packages", skipped).
			Msg("osv: packages on ecosystems OSV does not serve were not queried — reported incomplete, not clean")
	}

	idsByPkg, partial, err := c.queryIDs(ctx, queryable)
	if err != nil {
		return fmt.Errorf("QueryEach: %w", err)
	}
	ps.idsByPkg = idsByPkg
	for p := range partial {
		ps.incomplete[p] = true
	}
	for i, p := range sorted {
		for _, id := range idsByPkg[p] {
			ps.askers[id] = append(ps.askers[id], int32(i))
		}
	}

	parts := partition(sorted, idsByPkg, c.partAdvisories)
	for k, part := range parts {
		for _, p := range part {
			for _, id := range idsByPkg[p] {
				ps.lastPart[id] = k
			}
		}
	}
	for k, part := range parts {
		if err := c.answer(ctx, ps, k, part, fn); err != nil {
			return fmt.Errorf("QueryEach: %w", err)
		}
	}
	log.FromContext(ctx).Info().Int("packages", len(sorted)).Int("parts", len(parts)).
		Int("advisories", len(ps.askers)).Int("fetched", ps.fetched).Int("from_cache", ps.cached).
		Int("failed", ps.failed).Msg("osv: advisories read")
	if ps.failed > 0 && ps.fetched == 0 {
		return fmt.Errorf("QueryEach: all %d advisory fetches failed", ps.failed)
	}
	return nil
}

// partition splits sorted into consecutive parts of at most maxAdvisories
// distinct advisories. A package naming more than maxAdvisories alone is a
// part of its own: its advisories are matched together (Hits).
func partition(sorted []Package, idsByPkg map[Package][]string, maxAdvisories int) [][]Package {
	var (
		parts [][]Package
		part  []Package
		seen  = map[string]bool{}
	)
	for _, p := range sorted {
		added := 0
		for _, id := range idsByPkg[p] {
			if !seen[id] {
				added++
			}
		}
		if len(part) > 0 && len(seen)+added > maxAdvisories {
			parts = append(parts, part)
			part, seen = nil, map[string]bool{}
		}
		part = append(part, p)
		for _, id := range idsByPkg[p] {
			seen[id] = true
		}
	}
	if len(part) > 0 {
		parts = append(parts, part)
	}
	return parts
}

// answer reads part k's advisories (from the cache, else hydrated), matches
// them to its packages and hands the result to fn. Advisories a later part
// needs are cached; the cache drops each one after its last part.
func (c *Client) answer(ctx context.Context, ps *pass, k int, part []Package, fn func(Part) error) error {
	vulns := map[string]Vuln{}
	toFetch := map[string][]Package{}
	for _, p := range part {
		for _, id := range ps.idsByPkg[p] {
			if _, ok := vulns[id]; ok {
				continue
			}
			if _, ok := toFetch[id]; ok {
				continue
			}
			if v, ok := ps.cache.get(id); ok {
				vulns[id] = v
				ps.cached++
				continue
			}
			toFetch[id] = ps.askersOf(id)
		}
	}
	got, lost, err := c.hydrate(ctx, toFetch)
	if err != nil {
		return fmt.Errorf("answer: %w", err)
	}
	ps.fetched, ps.failed = ps.fetched+len(got), ps.failed+len(lost)
	for id, v := range got {
		vulns[id] = v
		if ps.lastPart[id] > k {
			ps.cache.put(id, v)
		}
	}

	out := make(map[Package][]Vuln, len(part))
	inc := map[Package]bool{}
	for _, pkg := range part {
		if ps.incomplete[pkg] {
			inc[pkg] = true
		}
		for _, id := range ps.idsByPkg[pkg] {
			if v, ok := vulns[id]; ok {
				if v.withdrawn {
					continue
				}
				if targetFor(pkg.Ecosystem).recheck && v.noAffected {
					inc[pkg] = true
					continue
				}
				if v.affectsPackage(pkg) {
					out[pkg] = append(out[pkg], v)
				}
			} else if lost[id] {
				inc[pkg] = true // an advisory this package needs was not hydrated
			}
		}
	}
	for id := range vulns {
		if ps.lastPart[id] <= k {
			ps.cache.drop(id)
		}
	}
	if err := fn(Part{Packages: part, Affected: out, Incomplete: inc}); err != nil {
		return fmt.Errorf("answer: %w", err)
	}
	return nil
}

// advisoryCache holds trimmed advisories for a later part, within max bytes
// (vulnBytes); an advisory that does not fit is fetched again when asked.
type advisoryCache struct {
	max, bytes int64
	held       map[string]cachedVuln
}

type cachedVuln struct {
	v    Vuln
	size int64
}

func (c *advisoryCache) get(id string) (Vuln, bool) {
	e, ok := c.held[id]
	return e.v, ok
}

func (c *advisoryCache) put(id string, v Vuln) {
	size := vulnBytes(v)
	if _, ok := c.held[id]; ok || c.bytes+size > c.max {
		return
	}
	c.held[id] = cachedVuln{v: v, size: size}
	c.bytes += size
}

func (c *advisoryCache) drop(id string) {
	if e, ok := c.held[id]; ok {
		delete(c.held, id)
		c.bytes -= e.size
	}
}

// vulnBytes estimates a decoded advisory's heap size: string bytes plus a
// 16-byte header per string and a fixed cost per struct.
func vulnBytes(v Vuln) int64 {
	n := 256 + len(v.ID) + len(v.Summary) + len(v.Details)
	for _, s := range slices.Concat(v.Aliases, v.Upstream) {
		n += 16 + len(s)
	}
	for _, s := range v.scores {
		n += 32 + len(s.Type) + len(s.Score)
	}
	for _, a := range v.affected {
		n += 160 + len(a.Package.Ecosystem) + len(a.Package.Name) + len(a.EcosystemSpecific.Urgency)
		for _, ver := range a.Versions {
			n += 16 + len(ver)
		}
		for _, r := range a.Ranges {
			n += 40 + len(r.Type)
			for _, e := range r.Events {
				n += 64 + len(e.Introduced) + len(e.Fixed) + len(e.LastAffected) + len(e.Limit)
			}
		}
	}
	return int64(n)
}
