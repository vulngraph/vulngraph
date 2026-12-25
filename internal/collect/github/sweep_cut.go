package github

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Where a sweep was when its context ended, for the partial reason.
const (
	cutBeforeSources = "before the repository source scan"
	cutInSources     = "during the repository source scan"
	cutInSBOM        = "during the dependency (SBOM) reads"
	cutAtSBOMReserve = "during the repository source scan, at the time held back for the dependency (SBOM) reads"
)

// sweepOrder is the order one sweep reads its repositories in: least recently
// read first (cfg's collect.ScopeReadsConfigKey, which sync keeps between
// sweeps, one scope per repository full name), a repository never read before
// all others, ties in the listing's order. Every per-repository phase walks
// repositories in this order, so a sweep the collection deadline ends reads
// the oldest ones first and the next sweep starts where it stopped.
func sweepOrder(cfg map[string]string, repos []repo) []repo {
	reads := collect.DecodeScopeReads(cfg[collect.ScopeReadsConfigKey])
	out := slices.Clone(repos)
	slices.SortStableFunc(out, func(a, b repo) int { return reads[a.FullName].Compare(reads[b.FullName]) })
	return out
}

// repoNames is the full name of each repository, in order.
func repoNames(repos []repo) []string {
	out := make([]string, len(repos))
	for i, r := range repos {
		out[i] = r.FullName
	}
	return out
}

// partialCauses are a sweep's partial reasons, and whether any of them is
// something other than a budget running out (collect.Result.BudgetOnly).
type partialCauses struct {
	reasons []string
	// other: a reason no budget explains (a permission gap, a failed read, a
	// repository listing that stopped early), or one nobody classified.
	other bool
}

// budget adds a reason a budget alone explains: GitHub's rate limits or the
// per-sweep read budget. The next sweep has the budget again.
func (p *partialCauses) budget(reason string) { p.reasons = append(p.reasons, reason) }

// gap adds a reason no budget explains.
func (p *partialCauses) gap(reason string) {
	p.reasons = append(p.reasons, reason)
	p.other = true
}

// earlyCutResult is what a sweep whose context ended before the repository
// source scan can stand behind: no repository was read through every phase,
// so none is reported and every one is unread, and only GHAS alerts and the
// closures GitHub itself reported are kept, when that phase finished before
// the end. Nothing is marked complete, so nothing is retired for its absence.
// It reads no repository, so it is not BudgetOnly: a sweep that made no
// progress is not one the next sweep continues.
func earlyCutResult(repos []repo, ghasRead bool, ghas ghasOutput, causes partialCauses) collect.Result {
	res := collect.Result{
		Partial:      true,
		UnreadScopes: repoNames(repos),
	}
	if ghasRead {
		res.Findings, res.ClosedFindings = ghas.findings, ghas.closed
	}
	res.PartialReasons = append(slices.Clone(causes.reasons), cutReason(cutBeforeSources, len(repos), len(repos)))
	return res
}

// ghasOutput is what the GHAS phase returned.
type ghasOutput struct {
	findings []finding.Finding
	closed   []collect.FindingClosure
}

// cutResult narrows a sweep whose context ended during the source scan or the
// SBOM reads to the repositories it read through every phase (read: their
// source scan finished before the end, and every earlier phase finished for
// all repositories). An unread repository's asset is left out rather than
// written with its unread facts missing, so its stored row keeps what the last
// sweep that read it saw; its derived rows were never kept (the source scan
// drops a repository the end cut). closures replaces the result's closures
// with ones computed over the read repositories only.
//
// The narrowed result is built fresh from full's observations, never its
// completeness claims: a claim made before the end may rest on a read the end
// cut short, so the sweep is partial and claims no listing complete, and an
// unread repository, or anything it declares, is never retired. The one claim
// kept is a read repository's own workflows (repoWorkflowsFamily): it rests on
// that repository's reads alone, which finished before the end.
//
// The cut is the collection's time budget, so the sweep stays BudgetOnly when
// every other cause was a budget too.
func cutResult(full collect.Result, repos []repo, read map[string]bool, closures []collect.FindingClosure, phase string) collect.Result {
	res := collect.Result{
		Edges:             full.Edges,
		Findings:          full.Findings,
		ClosedFindings:    closures,
		UndecidedFindings: full.UndecidedFindings,
		Partial:           true,
		PartialReasons:    full.PartialReasons,
		BudgetOnly:        !full.Partial || full.BudgetOnly,
	}
	for _, a := range full.Assets {
		if a.Type == "github_repo" && !read[a.ID] {
			continue
		}
		res.Assets = append(res.Assets, a)
	}
	for _, r := range repos {
		if read[r.FullName] {
			res.ReadScopes = append(res.ReadScopes, r.FullName)
		} else {
			res.UnreadScopes = append(res.UnreadScopes, r.FullName)
		}
	}
	// A repository read through every phase before the end proves its own
	// workflows, whatever the end left unread elsewhere: its claim stands.
	for _, se := range full.CompletedEnumerations {
		if name, ok := strings.CutSuffix(se.Scope, "/"+repoWorkflowsFamily); ok && read[name] {
			res.CompletedEnumerations = append(res.CompletedEnumerations, se)
		}
	}
	res.PartialReasons = append(slices.Clone(res.PartialReasons), cutReason(phase, len(res.UnreadScopes), len(repos)))
	return res
}

// readRepos keeps the repositories in read, in order.
func readRepos(repos []repo, read map[string]bool) []repo {
	var out []repo
	for _, r := range repos {
		if read[r.FullName] {
			out = append(out, r)
		}
	}
	return out
}

func cutReason(phase string, unread, total int) string {
	return fmt.Sprintf("collection stopped %s: read %d of %d repositories; the next sync continues with the rest (%d not read this sweep are read first)",
		phase, total-unread, total, unread)
}
