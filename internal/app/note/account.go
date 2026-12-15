package note

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Thresholds that turn an account's IaC attribution into a verdict on an
// account-level claim, and into a suggested declaration. A share is the part of
// the account's IaC-attributed resources that one repo (or team) holds. Anything
// readable that is not fresh is contradicted, with the share in the reason.
const (
	// AccountFreshShare: a declared repo or team that leads and holds at least
	// this share is confirmed by the evidence. A team is judged only when the
	// resources whose CODEOWNERS team could be read are themselves at least this
	// share of the account's attributed resources.
	AccountFreshShare = 0.5
	// AccountSuggestShare: a repo or team holding at least this share is
	// proposed as a declaration.
	AccountSuggestShare = 0.8
	// AccountSuggestMinResources: an account with fewer IaC-attributed
	// resources gets no suggestion; a handful of resources is not a pattern.
	AccountSuggestMinResources = 20
)

const noAttribution = "no IaC-attributed resources to compare in this account"

// SameRepo compares repo names case-insensitively, ignoring a host prefix or .git suffix.
func SameRepo(observed, declared string) bool {
	return repoKey(observed) == repoKey(declared)
}

func repoKey(repo string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(repo), "github.com/"), ".git")
}

// PathWithin reports whether an observed declaring file is the declared path or under it.
func PathWithin(observed, declared string) bool {
	observed, declared = path.Clean(observed), path.Clean(declared)
	return observed == declared || strings.HasPrefix(observed, declared+"/")
}

// share is how many of an account's resources one repo or team holds.
type share struct {
	value string
	n     int
}

// tally adds n to the entry for key, remembering the first spelling seen.
type tally struct {
	names  map[string]string
	counts map[string]int
	total  int
}

func newTally() *tally { return &tally{names: map[string]string{}, counts: map[string]int{}} }

func (t *tally) add(key, name string, n int) {
	if _, ok := t.names[key]; !ok {
		t.names[key] = name
	}
	t.counts[key] += n
	t.total += n
}

// ranked returns the entries largest first, ties by key so the order is stable.
func (t *tally) ranked() []share {
	keys := make([]string, 0, len(t.counts))
	for k := range t.counts {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if t.counts[a] != t.counts[b] {
			return t.counts[b] - t.counts[a]
		}
		return strings.Compare(a, b)
	})
	out := make([]share, len(keys))
	for i, k := range keys {
		out[i] = share{t.names[k], t.counts[k]}
	}
	return out
}

func repoTally(groups []asset.AttributionGroup) *tally {
	t := newTally()
	for _, g := range groups {
		t.add(repoKey(g.Repo), g.Repo, g.Resources)
	}
	return t
}

// teamTally counts only the resources whose repo names a CODEOWNERS team: a
// resource whose team could not be read says nothing for or against one.
func teamTally(groups []asset.AttributionGroup) *tally {
	t := newTally()
	for _, g := range groups {
		if g.Team != "" {
			t.add(g.Team, g.Team, g.Resources)
		}
	}
	return t
}

func percent(n, total int) int { return n * 100 / total }

// CheckAccountClaim compares an account-level deploys_from, module_source,
// accountable_team or reviewers claim with how the account's IaC-attributed
// resources split across repos and CODEOWNERS teams. Fresh needs the declared
// value to lead and hold at least AccountFreshShare; anything else readable is
// contradicted; no attributed resources, a truncated read or an account not seen
// recently is unknown, never fresh.
func CheckAccountClaim(c Note, att asset.AccountAttribution, now time.Time) Observation {
	switch {
	case att.NewestSeen.IsZero() || now.Sub(att.NewestSeen) > graphschema.EdgeFreshnessWindow:
		return Observation{State: CheckUnknown, Reason: "the account was not seen in recent syncs"}
	case att.Truncated:
		return Observation{State: CheckUnknown, Reason: "the account's resources are spread over too many repos to compare"}
	}
	switch c.Relation {
	case RelationDeploysFrom, RelationModuleSource:
		return checkAccountRepo(c, att.Groups)
	case RelationAccountableTeam, RelationReviewers:
		return checkAccountTeams(c, att.Groups)
	}
	return Observation{State: CheckUnknown, Reason: "this relation is not checked"}
}

func checkAccountRepo(c Note, groups []asset.AttributionGroup) Observation {
	repo, declaredPath, _ := c.DeclaredRepo()
	all := repoTally(groups)
	if all.total == 0 {
		return Observation{State: CheckUnknown, Reason: noAttribution}
	}
	declared, unobserved := 0, 0
	for _, g := range groups {
		if !SameRepo(g.Repo, repo) {
			continue
		}
		switch {
		case declaredPath == "", g.Path != "" && PathWithin(g.Path, declaredPath):
			declared += g.Resources
		case g.Path == "":
			unobserved += g.Resources
		}
	}
	other := leader(all.ranked(), func(s share) bool { return !SameRepo(s.value, repo) })
	return judgeShare("the declared repo", "deploys", declared, unobserved, all.total, other)
}

func checkAccountTeams(c Note, groups []asset.AttributionGroup) Observation {
	all := teamTally(groups)
	if all.total == 0 {
		return Observation{State: CheckUnknown, Reason: "no CODEOWNERS team could be read for this account's IaC-attributed resources"}
	}
	if attributed := repoTally(groups).total; float64(all.total)/float64(attributed) < AccountFreshShare {
		return Observation{State: CheckUnknown, Reason: fmt.Sprintf("a CODEOWNERS team could be read for only %d%% of this account's IaC-attributed resources", percent(all.total, attributed))}
	}
	declaredSet := map[string]bool{}
	for _, t := range c.DeclaredTeams() {
		declaredSet[asset.NormalizeOwner(t)] = true
	}
	declared := 0
	for _, s := range all.ranked() {
		if declaredSet[s.value] {
			declared += s.n
		}
	}
	other := leader(all.ranked(), func(s share) bool { return !declaredSet[s.value] })
	label := "the declared team"
	if c.Relation == RelationReviewers {
		label = "the declared teams"
	}
	return judgeShare(label, "owns", declared, 0, all.total, other)
}

// leader is the largest entry the keep function accepts, or the zero share.
func leader(ranked []share, keep func(share) bool) share {
	for _, s := range ranked {
		if keep(s) {
			return s
		}
	}
	return share{}
}

// judgeShare turns the declared value's count, the strongest other entry and the
// total into an observation. unobserved counts resources of the declared repo
// whose declaring path is not known, which a path-qualified claim can neither
// confirm nor deny.
func judgeShare(label, verb string, declared, unobserved, total int, other share) Observation {
	frac := func(n int) float64 { return float64(n) / float64(total) }
	switch {
	case frac(declared) >= AccountFreshShare && declared > other.n:
		return Observation{State: CheckFresh, Reason: fmt.Sprintf("%s holds %d%% of this account's %d IaC-attributed resources", label, percent(declared, total), total)}
	case unobserved > 0 && frac(declared+unobserved) >= AccountFreshShare && declared+unobserved > other.n:
		return Observation{State: CheckUnknown, Reason: "the declared repo is observed but not its path"}
	case frac(other.n) >= AccountFreshShare:
		return Observation{State: CheckContradicted, Reason: fmt.Sprintf("%s holds %d%% of this account's IaC-attributed resources, %s only %d%%", other.value, percent(other.n, total), label, percent(declared, total))}
	}
	return Observation{State: CheckContradicted, Reason: fmt.Sprintf("%s %s only %d%% of this account", label, verb, percent(declared, total))}
}
