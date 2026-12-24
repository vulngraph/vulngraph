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

// OwnerFilter selects assets whose owner tag (the first of Keys present, as
// TagOwner reads it) normalises to Team. Only the tag tier is selectable in
// the list: CODEOWNERS and IaC owners are resolved per asset from the graph.
type OwnerFilter struct {
	Team string
	Keys []string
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

// ErrFilterSetTooLarge is a list read whose running or exposure filter
// matched more graph edges than one read may hold in a set (listSetBytes):
// the read failed rather than answer from a cut set.
var ErrFilterSetTooLarge = errors.New("asset: the running or exposure filter matched too many graph edges")

// FilterSetTooLargeDetail is what to tell a caller whose read hit
// ErrFilterSetTooLarge.
const FilterSetTooLargeDetail = "the running or exposure filter matched too many graph edges to evaluate; narrow by kind, type or account"

// RunningGapError is ErrRunningUnmeasured with the inventory's gap.
type RunningGapError struct{ Gap string }

func (e *RunningGapError) Error() string { return ErrRunningUnmeasured.Error() + ": " + e.Gap }

func (e *RunningGapError) Unwrap() error { return ErrRunningUnmeasured }
