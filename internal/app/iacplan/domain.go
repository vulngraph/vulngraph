// Package iacplan judges a Terraform plan a CI job submits: the planned
// resources are translated onto the asset types the live collectors produce
// and run through the live posture checks, so a build can fail on the same
// rule, with the same ID, that would fire on the deployed resource. Nothing
// is stored: the plan, its values and the findings live only for the
// request, and only counts reach the audit log.
package iacplan

import "errors"

// MaxBodyBytes caps the request body. `terraform show -json` of a large root
// module runs to tens of megabytes; past this, split the plan per root module.
const MaxBodyBytes = 32 << 20

// Errors a submission can fail with.
var (
	ErrForbidden   = errors.New("iacplan: forbidden")
	ErrInvalid     = errors.New("iacplan: invalid plan")
	ErrRateLimited = errors.New("iacplan: rate limited")
	ErrTooLarge    = errors.New("iacplan: plan too large")
	// ErrBusy: every plan slot is in use; retry shortly.
	ErrBusy = errors.New("iacplan: busy")
)

// Principal is the authenticated API key a submission arrives with. UserID is
// set instead for a signed-in session, which may not submit.
type Principal struct {
	KeyID     string
	Scope     string
	OwnerRole string
	UserID    string
}

// scopeIaC and roleAdmin mirror apikey.ScopeIaC and auth.RoleAdmin; the domain
// imports neither so it stays free of infrastructure.
const (
	scopeIaC  = "iac"
	roleAdmin = "admin"
)

// MaySubmit reports whether p may submit a plan: an iac-scoped key whose owner
// is still an admin. Demoting the owner switches the key off.
func (p Principal) MaySubmit() bool {
	return p.KeyID != "" && p.Scope == scopeIaC && p.OwnerRole == roleAdmin
}

// caller names who made a request, for the refusal audit budget.
func (p Principal) caller() string {
	switch {
	case p.KeyID != "":
		return "key:" + p.KeyID
	case p.UserID != "":
		return "user:" + p.UserID
	}
	return "anonymous"
}

// Finding is one live check a planned resource violates.
type Finding struct {
	CheckID     string
	Title       string
	Severity    string
	Resource    string // the plan address, module path and index included
	AssetType   string // the live asset type the check judged
	Remediation string
}

// Result is the judgement of one plan.
type Result struct {
	Findings []Finding
	// Resources is how many planned resources a translator read.
	Resources int
	// Evaluated and Unknown count the (resource, check) pairs a check could and
	// could not settle. Unknown is not clean: those checks need a value the
	// plan only knows after apply.
	Evaluated, Unknown int
	// FailOn is the severity threshold the caller asked for ("" for none),
	// and Failed whether any finding is at or above it.
	FailOn string
	Failed bool
}

// severityRank orders severities for the fail_on threshold.
var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// ValidFailOn reports whether s is a severity a build can fail on.
func ValidFailOn(s string) bool {
	_, ok := severityRank[s]
	return ok
}

// AtLeast reports whether severity sev is at or above threshold.
func AtLeast(sev, threshold string) bool {
	r, ok := severityRank[sev]
	return ok && r >= severityRank[threshold]
}

// Audit vocabulary.
const (
	AuditActionSubmit = "iac.plan_submit"
	AuditTargetKey    = "api_key"
	OutcomeAccepted   = "accepted"
	OutcomeRejected   = "rejected"
)
