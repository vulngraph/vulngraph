package conformance

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// Target is the listing a fault hits: the claim family it would prove
// complete (forget's "<scope>/<family>" grammar), the scope it is read in,
// the account it reads and the asset types it lists. Permission is the
// action a refusal must name.
type Target struct {
	Family     string
	Scope      string
	Account    string
	Types      []string
	Permission string
}

// ClaimKey is the claim a scope's listing would make.
func (t Target) ClaimKey() string { return t.Scope + "/" + t.Family }

// Violation is one way a result breaks the collector contract.
type Violation struct {
	Rule   string
	Detail string
}

func (v Violation) String() string { return v.Rule + ": " + v.Detail }

// The contract rules, as reports name them.
const (
	RuleUnknownNotClean = "partial_is_unknown"
	RuleClaimShape      = "claims_per_type_and_account"
	RuleThrottleBudget  = "throttle_is_budget"
	RuleNamesPermission = "refusal_names_permission"
	RuleUnitScope       = "unit_failure_stays_in_its_scope"
	RuleRunNote         = "run_note_sums_units"
	RuleRetry           = "retry_does_not_double_count"
)

// Faulted checks a sweep whose read of target failed as class against the
// same sweep read clean. Whatever the class, the sweep is partial and
// nothing claims the target's listing complete, so its absent rows read as
// unknown, never as deleted. A throttle or a deadline is a budget alone; a
// refusal is not, and its note names the permission.
func Faulted(clean, faulted collect.Result, target Target, class Class) []Violation {
	var out []Violation
	if !faulted.Partial {
		out = append(out, Violation{RuleUnknownNotClean, fmt.Sprintf("a %s on %s left the sweep whole (Partial false)", class, target.ClaimKey())})
	}
	lost := lostRows(clean, faulted, target)
	for _, se := range faulted.CompletedEnumerations {
		if se.Scope == target.ClaimKey() {
			out = append(out, Violation{RuleUnknownNotClean, fmt.Sprintf("a %s on %s still claims it complete (%v, %d)", class, se.Scope, se.Types, se.Count)})
		}
	}
	for _, row := range lost {
		if by := coveredBy(faulted.CompletedEnumerations, row.account, row.region, row.typ); by != "" {
			out = append(out, Violation{RuleUnknownNotClean, fmt.Sprintf("%s %s is absent after a %s and %s claims its scope complete", row.typ, row.id, class, by)})
		}
	}
	switch class {
	case Throttle, Timeout:
		if faulted.Partial && !faulted.BudgetOnly {
			out = append(out, Violation{RuleThrottleBudget, fmt.Sprintf("a %s on %s is not BudgetOnly: %s", class, target.ClaimKey(), strings.Join(faulted.PartialReasons, "; "))})
		}
	case Forbidden:
		if faulted.BudgetOnly {
			out = append(out, Violation{RuleNamesPermission, "a refusal reads as a budget (BudgetOnly)"})
		}
		if target.Permission != "" && !slices.ContainsFunc(faulted.PartialReasons, func(r string) bool { return strings.Contains(r, target.Permission) }) {
			out = append(out, Violation{RuleNamesPermission, fmt.Sprintf("no partial reason names %s: %q", target.Permission, faulted.PartialReasons)})
		}
	case ServerError, CutPage, Unreachable:
	}
	return out
}

// Claims checks every claim a result makes: one asset type each, the
// account it read when the provider has accounts, and a count the delivered
// rows of that type in that scope and account meet (the sync's own
// delivery check). Duplicates of one (scope, type, account) are refused too.
func Claims(res collect.Result, accounts bool) []Violation {
	var out []Violation
	seen := map[string]bool{}
	for _, se := range res.CompletedEnumerations {
		sc, enforceable := forget.ParseScope(se.Scope)
		if !enforceable {
			continue
		}
		if len(se.Types) != 1 {
			out = append(out, Violation{RuleClaimShape, fmt.Sprintf("%s claims %d types in one count (%v)", se.Scope, len(se.Types), se.Types)})
		}
		if accounts && se.Account == "" {
			out = append(out, Violation{RuleClaimShape, se.Scope + " claims no account"})
		}
		for _, t := range se.Types {
			key := se.Scope + " " + t + " " + se.Account
			if seen[key] {
				out = append(out, Violation{RuleClaimShape, "duplicate claim " + key})
			}
			seen[key] = true
			if n := delivered(res, se.Account, sc, t); n < se.Count {
				out = append(out, Violation{RuleClaimShape, fmt.Sprintf("%s %s claims %d and delivers %d", se.Scope, t, se.Count, n)})
			}
		}
	}
	return out
}

func delivered(res collect.Result, account string, sc forget.Scope, typ string) int {
	n := 0
	for _, a := range res.Assets {
		if a.Type == typ && (account == "" || a.AccountID == account) && (!sc.Family.RegionScoped || a.Region == sc.Region) {
			n++
		}
	}
	return n
}

// row is one listed asset.
type row struct{ id, typ, account, region string }

// lostRows are the target's rows the clean sweep listed and the faulted one
// did not.
func lostRows(clean, faulted collect.Result, target Target) []row {
	have := map[string]bool{}
	for _, a := range faulted.Assets {
		have[a.Type+" "+a.ID] = true
	}
	var out []row
	for _, a := range clean.Assets {
		if !slices.Contains(target.Types, a.Type) || have[a.Type+" "+a.ID] {
			continue
		}
		if target.Account != "" && a.AccountID != target.Account {
			continue
		}
		out = append(out, row{id: a.ID, typ: a.Type, account: a.AccountID, region: a.Region})
	}
	return out
}

// coveredBy names a claim that covers (account, region, type), as the sync's
// deletion reconciliation reads claims, or "" when none does.
func coveredBy(claims []collect.ScopeEnumeration, account, region, typ string) string {
	for _, se := range claims {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok || !slices.Contains(sc.Family.Types, typ) || !slices.Contains(se.Types, typ) {
			continue
		}
		if se.Account != "" && se.Account != account {
			continue
		}
		if sc.Family.RegionScoped && sc.Region != region {
			continue
		}
		return se.Scope
	}
	return ""
}

// Unit is one unit of a split sweep (collect.ScopedCollector.PlanScopes).
type Unit []string

// UnitFailed checks a split sweep joined without one unit's part (its job
// failed or never ran) against the sweep joined from every part. Only the
// failed unit's scopes are unread; every claim on them is gone; every
// claim another unit made stands, with its count. claimPrefix maps a unit's
// scope to the prefix its claims carry; wide names the claims that rest on
// every unit (a GitHub installation's own listings), which Join makes only
// when every unit reported.
func UnitFailed(whole, joined collect.Result, failed Unit, claimPrefix func(scope string) string, wide func(claim string) bool) []Violation {
	var out []Violation
	if !joined.Partial {
		out = append(out, Violation{RuleUnitScope, fmt.Sprintf("a sweep without unit %v reads whole", failed)})
	}
	for _, s := range joined.UnreadScopes {
		if !slices.Contains(failed, s) {
			out = append(out, Violation{RuleUnitScope, fmt.Sprintf("scope %s is unread though only unit %v failed", s, failed)})
		}
	}
	for _, s := range failed {
		if !slices.Contains(joined.UnreadScopes, s) {
			out = append(out, Violation{RuleUnitScope, fmt.Sprintf("the failed unit's scope %s is not named unread", s)})
		}
	}
	onFailed := func(se collect.ScopeEnumeration) bool {
		return slices.ContainsFunc(failed, func(s string) bool { return strings.HasPrefix(se.Scope, claimPrefix(s)+"/") })
	}
	for _, se := range joined.CompletedEnumerations {
		if onFailed(se) {
			out = append(out, Violation{RuleUnitScope, fmt.Sprintf("the failed unit's scope still claims %s", se.Scope)})
		}
	}
	got := claimCounts(joined)
	for _, se := range whole.CompletedEnumerations {
		if onFailed(se) || (wide != nil && wide(se.Scope)) {
			continue
		}
		for _, t := range se.Types {
			key := se.Scope + " " + t + " " + se.Account
			if count, ok := got[key]; !ok {
				out = append(out, Violation{RuleUnitScope, fmt.Sprintf("%s, another unit's claim, is lost with unit %v", key, failed)})
			} else if count != se.Count {
				out = append(out, Violation{RuleUnitScope, fmt.Sprintf("%s, another unit's claim, counts %d instead of %d", key, count, se.Count)})
			}
		}
	}
	return out
}

// RunNote checks that a join's note carries every part's: each partial
// reason any part gave is in the joined result, verbatim or summed (the same
// words, each number the sum of the parts' that gave it), and each unread
// scope is, so a run of several faulted units names each of them.
func RunNote(parts []collect.Part, joined collect.Result) []Violation {
	var out []Violation
	sums := map[string][]int{}
	for _, p := range parts {
		for _, r := range p.Result.PartialReasons {
			tmpl, nums := template(r)
			if prev, ok := sums[tmpl]; ok && len(prev) == len(nums) {
				for i := range nums {
					prev[i] += nums[i]
				}
				continue
			}
			sums[tmpl] = nums
		}
		for _, s := range p.Result.UnreadScopes {
			if !slices.Contains(joined.UnreadScopes, s) {
				out = append(out, Violation{RuleRunNote, fmt.Sprintf("unit %v's unread scope %s is not in the run's", p.Scopes, s)})
			}
		}
		if p.Result.Partial && !joined.Partial {
			out = append(out, Violation{RuleRunNote, fmt.Sprintf("unit %v is partial and the run is not", p.Scopes)})
		}
	}
	for tmpl, want := range sums {
		found := false
		for _, j := range joined.PartialReasons {
			if jt, got := template(j); jt == tmpl && slices.Equal(got, want) {
				found = true
			}
		}
		if !found {
			out = append(out, Violation{RuleRunNote, fmt.Sprintf("the units' %q (summed %v) is not in the run's note %q", tmpl, want, joined.PartialReasons)})
		}
	}
	return out
}

// template is a note with its numbers taken out, and the numbers.
func template(s string) (string, []int) {
	var b strings.Builder
	var nums []int
	n, in := 0, false
	for _, c := range s + " " {
		if c >= '0' && c <= '9' {
			n, in = n*10+int(c-'0'), true
			continue
		}
		if in {
			nums = append(nums, n)
			b.WriteByte('#')
			n, in = 0, false
		}
		b.WriteRune(c)
	}
	return strings.TrimSuffix(b.String(), " "), nums
}

// Retried checks a join whose retried unit's part replaced its failed
// attempt against the join of the parts read clean the first time: the same
// claims with the same counts, each once, and the same rows.
func Retried(clean, retried collect.Result) []Violation {
	var out []Violation
	want, got := claimCounts(clean), claimCounts(retried)
	for k, n := range got {
		if want[k] != n {
			out = append(out, Violation{RuleRetry, fmt.Sprintf("%s counts %d after a retry, %d read once", k, n, want[k])})
		}
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			out = append(out, Violation{RuleRetry, k + " is not claimed after a retry"})
		}
	}
	if len(retried.CompletedEnumerations) != len(clean.CompletedEnumerations) {
		out = append(out, Violation{RuleRetry, fmt.Sprintf("%d claims after a retry, %d read once", len(retried.CompletedEnumerations), len(clean.CompletedEnumerations))})
	}
	if a, b := rowSet(clean), rowSet(retried); !maps.Equal(a, b) {
		out = append(out, Violation{RuleRetry, "the distinct rows after a retry differ from those read once"})
	}
	if len(retried.Assets) != len(clean.Assets) {
		out = append(out, Violation{RuleRetry, fmt.Sprintf("%d rows after a retry, %d read once", len(retried.Assets), len(clean.Assets))})
	}
	if retried.Partial != clean.Partial {
		out = append(out, Violation{RuleRetry, fmt.Sprintf("partial %v after a retry, %v read once: %q", retried.Partial, clean.Partial, retried.PartialReasons)})
	}
	return out
}

func claimCounts(res collect.Result) map[string]int {
	out := map[string]int{}
	for _, se := range res.CompletedEnumerations {
		for _, t := range se.Types {
			out[se.Scope+" "+t+" "+se.Account] += se.Count
		}
	}
	return out
}

func rowSet(res collect.Result) map[string]bool {
	out := map[string]bool{}
	for _, a := range res.Assets {
		out[a.Type+" "+a.ID] = true
	}
	return out
}
