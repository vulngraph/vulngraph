package sandbox

import (
	"fmt"
	"sync"
)

// The sandbox's memory comes out of the container it runs in: the children
// are processes of the same pod, so their memory counts against the same
// cgroup limit as the parent's, and a container OOM kill (memory.oom.group)
// takes the parent with them. PlanMemory sizes the children from that limit
// so their worst case, every child at its hard ceiling at once, fits beside
// the parent; the parent subtracts Plan.Total from its own Go budget.
const (
	// SharePercent is the share of the container limit the children may use
	// in all.
	SharePercent = 20
	// maxChildMemory and minChildMemory bound one child's hard ceiling
	// (RLIMIT_DATA). Below the floor a child cannot scan a repository of any
	// size worth scanning, so fewer children run rather than smaller ones.
	maxChildMemory int64 = 1536 << 20
	minChildMemory int64 = 512 << 20
	// defaultChildren is how many run at once when memory allows.
	defaultChildren = 2
	// devMemory is the per-child ceiling with no container limit to read
	// (a developer machine).
	devMemory int64 = 1 << 30
)

// Plan is how many children run at once and the memory each may use.
type Plan struct {
	Children    int
	ChildMemory int64 // each child's hard ceiling
	Total       int64 // Children × ChildMemory: what the parent leaves for them
	Reason      string
}

// PlanMemory sizes the sandbox from the container's memory limit
// (cgroupLimit, 0 when unknown) or, when set, an explicit total in bytes
// (configured, from IAC_SANDBOX_MEMORY_MIB). It runs defaultChildren
// children when each gets at least minChildMemory, one when only one does,
// and none — every scan then fails as partial — when not even one fits.
func PlanMemory(cgroupLimit, configured int64) Plan {
	total, source := configured, "IAC_SANDBOX_MEMORY_MIB"
	switch {
	case configured > 0:
	case cgroupLimit > 0:
		total, source = cgroupLimit*SharePercent/100, fmt.Sprintf("%d%% of the container limit", SharePercent)
	default:
		return Plan{Children: defaultChildren, ChildMemory: devMemory, Total: defaultChildren * devMemory,
			Reason: "no container memory limit visible; development defaults"}
	}
	for n := defaultChildren; n >= 1; n-- {
		if per := min(maxChildMemory, total/int64(n)); per >= minChildMemory {
			return Plan{Children: n, ChildMemory: per, Total: int64(n) * per,
				Reason: fmt.Sprintf("%d MiB (%s) split across %d", total>>20, source, n)}
		}
	}
	return Plan{Reason: fmt.Sprintf("%d MiB (%s) is below one child's %d MiB floor; Terraform scans are skipped as partial", total>>20, source, minChildMemory>>20)}
}

var (
	planMu   sync.Mutex
	active   = PlanMemory(0, 0)
	children = make(chan struct{}, active.Children)
)

// Configure installs a plan. Call it once, at startup, before any scan.
func Configure(p Plan) {
	planMu.Lock()
	defer planMu.Unlock()
	active = p
	children = make(chan struct{}, max(p.Children, 1))
}

// CurrentLimits are the limits a scan runs with under the installed plan.
func CurrentLimits() Limits {
	planMu.Lock()
	defer planMu.Unlock()
	l := defaultLimits
	l.Memory = active.ChildMemory
	return l
}

func slots() (chan struct{}, bool) {
	planMu.Lock()
	defer planMu.Unlock()
	return children, active.Children > 0
}
