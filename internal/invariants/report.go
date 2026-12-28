package invariants

import (
	"slices"
	"strings"
	"sync"
	"time"
)

// Statuses a check ends in.
const (
	StatusPass           = "pass"
	StatusFail           = "fail"
	StatusExempt         = "exempt"
	StatusExpectedFail   = "expected_fail"
	StatusUnexpectedPass = "unexpected_pass"
)

// Result is one check's outcome.
type Result struct {
	ID           string `json:"id"`
	Status       string `json:"status"`
	Detail       string `json:"detail,omitempty"`
	ExpectedFail string `json:"expected_fail,omitempty"`
}

// Report is INVARIANT_REPORT: every check the suite ran and how it ended.
type Report struct {
	mu        sync.Mutex
	Started   time.Time         `json:"started"`
	Duration  string            `json:"duration"`
	Phases    map[string]string `json:"phases"`
	Calls     int               `json:"calls"`
	Results   []Result          `json:"results"`
	Summary   map[string]int    `json:"summary"`
	catalogue Catalogue
	failures  map[string][]string
	passes    map[string]bool
}

// NewReport starts a report under the catalogue's exemptions.
func NewReport(cat Catalogue) *Report {
	return &Report{Started: time.Now().UTC(), Phases: map[string]string{}, catalogue: cat,
		failures: map[string][]string{}, passes: map[string]bool{}}
}

// Fail records one failure of a check. A check failing several times (one
// K1 class over many subjects) is one result listing each detail.
func (r *Report) Fail(id, detail string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures[id] = append(r.failures[id], detail)
}

// Pass records that a check ran and held.
func (r *Report) Pass(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.passes[id] = true
}

// Check records a check's outcome: detail "" passes.
func (r *Report) Check(id, detail string) {
	if detail == "" {
		r.Pass(id)
		return
	}
	r.Fail(id, detail)
}

// Phase records a phase's wall time.
func (r *Report) Phase(name string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Phases[name] = d.Round(time.Second).String()
}

// CountCall counts one surface call.
func (r *Report) CountCall() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Calls++
}

// Finish resolves every check against the exemptions. An expected failure
// that passed is reported unexpected_pass, which fails the suite: the fix
// landed and its exemption must go.
func (r *Report) Finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Duration = time.Since(r.Started).Round(time.Second).String()
	ids := map[string]bool{}
	for id := range r.failures {
		ids[id] = true
	}
	for id := range r.passes {
		ids[id] = true
	}
	for _, e := range r.catalogue.Exempt.Exemptions {
		if e.ExpectedFail != "" && !StaticCheck(e.ID) {
			ids[e.ID] = true
		}
	}
	r.Results = r.Results[:0]
	r.Summary = map[string]int{}
	sorted := make([]string, 0, len(ids))
	for id := range ids {
		sorted = append(sorted, id)
	}
	slices.Sort(sorted)
	for _, id := range sorted {
		res := Result{ID: id, Status: StatusPass}
		failed := r.failures[id]
		if len(failed) > 0 {
			res.Status = StatusFail
			res.Detail = strings.Join(failed[:min(len(failed), 10)], "; ")
			if len(failed) > 10 {
				res.Detail += "; …"
			}
		}
		if e, ok := r.catalogue.Exemption(id); ok {
			switch {
			case e.ExpectedFail != "" && len(failed) > 0:
				res.Status, res.ExpectedFail = StatusExpectedFail, e.ExpectedFail
			case e.ExpectedFail != "" && r.passes[id]:
				res.Status, res.ExpectedFail = StatusUnexpectedPass, e.ExpectedFail
			case e.ExpectedFail != "":
				res.Status, res.Detail = StatusFail, "expected to fail ("+e.ExpectedFail+") but never ran"
			case len(failed) > 0:
				res.Status = StatusExempt
			}
		}
		r.Results = append(r.Results, res)
		r.Summary[res.Status]++
	}
}

// Failed are the results that fail the suite.
func (r *Report) Failed() []Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Result
	for _, res := range r.Results {
		if res.Status == StatusFail || res.Status == StatusUnexpectedPass {
			out = append(out, res)
		}
	}
	return out
}
