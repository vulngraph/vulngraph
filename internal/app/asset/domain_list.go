package asset

import "errors"

// ListSort orders an inventory page. The zero value is newest first
// (last_seen DESC, id ASC); name sorts A to Z (name ASC, id ASC). The risk
// and finding-count orders come from the finding store's ranking and are
// RankedSort, not a Filter sort.
type ListSort string

const (
	SortLastSeen ListSort = ""
	SortName     ListSort = "name"
	// SortStoredRisk orders the risk ranking's tail by the published finding
	// risk, unknown last (repo_list_stored_risk.go). Internal: no request
	// parses to it.
	SortStoredRisk ListSort = "stored_risk"
)

// RankedSort is an order the finding store ranks: worst finding first, or
// most open findings first.
type RankedSort string

const (
	RankByRisk     RankedSort = "risk"
	RankByFindings RankedSort = "findings"
)

// TagFilter selects assets carrying a tag: key=value, or the key with any
// value when HasValue is false.
type TagFilter struct {
	Key      string
	Value    string
	HasValue bool
}

// OwnerFilter selects assets whose RESOLVED owner (ResolveOwnership: owner
// tag, CODEOWNERS, declaring repo) is Team or one of its aliases. The SQL
// predicate narrows to the candidates — an owner tag folding to one of
// MatchKeys, or no owner tag on a repository or on an asset some repository
// declares — and Lister resolves each candidate in Go (ownerKeep).
type OwnerFilter struct {
	Team string
	Keys []string
	// MatchKeys are the NormalizeOwner keys the owner must have: the alias
	// group of Team (OwnerAliases.MatchKeys). Empty means Team's own.
	MatchKeys []string
}

// matchKeys is MatchKeys, defaulted to Team's own NormalizeOwner key.
func (o OwnerFilter) matchKeys() []string {
	if len(o.MatchKeys) > 0 {
		return o.MatchKeys
	}
	return OwnerAliases{}.MatchKeys(o.Team)
}

// RunningFilter selects packages and container images by whether a live
// workload runs them (Footprint.Running's verdict). NoMeasurable is set by
// the caller when the workload inventory is complete, the one case "no" is a
// measurement; without it RunningNo selects nothing and RunningUnknown
// everything that is not running.
type RunningFilter struct {
	State        RunningState
	NoMeasurable bool
}

// RunningState is a running verdict: yes, no or unknown.
type RunningState string

const (
	RunningAny     RunningState = ""
	RunningYes     RunningState = "yes"
	RunningNo      RunningState = "no"
	RunningUnknown RunningState = "unknown"
)

// ErrRunningUnmeasured is returned for running=no when the workload
// inventory has a gap: nothing can be shown as not running.
var ErrRunningUnmeasured = errors.New("asset: running=no is unmeasured")

// ErrFilterSetTooLarge is a list read whose running, exposure or owner filter
// matched more graph edges than one read may hold in a set (listSetRows,
// listSetBytes): the read failed rather than answer from a cut set.
var ErrFilterSetTooLarge = errors.New("asset: the running, exposure or owner filter matched too many graph edges")

// FilterSetTooLargeDetail is what to tell a caller whose read hit
// ErrFilterSetTooLarge.
const FilterSetTooLargeDetail = "the running, exposure or owner filter matched too many graph edges to evaluate; narrow by kind, type or account"

// RunningGapError is ErrRunningUnmeasured with the inventory's gap.
type RunningGapError struct{ Gap string }

func (e *RunningGapError) Error() string { return ErrRunningUnmeasured.Error() + ": " + e.Gap }

func (e *RunningGapError) Unwrap() error { return ErrRunningUnmeasured }
