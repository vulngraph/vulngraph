// Package iac is the infrastructure-as-code scanner. It parses a repository's
// Terraform into a resource model (terraform.go, terraform_eval.go), projects
// each resource onto the asset its apply would create (posture.go and the
// translate_*.go tables) and runs the live posture registry
// (internal/checks) over those declared assets, so a declaration is judged by
// the same rule, with the same ID, as the deployed resource. A handful of
// bespoke rules (checks.go) cover what no live check reads. It does no I/O;
// the GitHub collector fetches the files and maps the returned Issues onto
// findings.
package iac

import "sort"

// Severity mirrors the finding severities without importing the finding
// package. The collector maps these strings onto finding.Severity.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Issue is one misconfiguration found on one Terraform resource. Neutral by
// design: the caller keys it onto whatever asset it likes (today: the repo).
type Issue struct {
	// RuleID is the live check ID for a registry check
	// ("aws-s3-public-read"), or a bespoke rule's "iac-tf-…" ID.
	RuleID    string
	Title     string
	Severity  string
	Resource  string // Resource.ResourceKey(), e.g. "aws_s3_bucket.assets"
	File      string // source file the resource was declared in
	Line      int    // line of the resource block
	AssetType string // the live asset type a registry check judged; "" for a bespoke rule
	Detail    string // what specifically is wrong
	Fix       string // remediation hint
}

// Result is one scan of a repository's Terraform.
type Result struct {
	Issues []Issue
	// ParseErrors holds the files that failed to parse; they were not scanned.
	ParseErrors map[string]error
	// Evaluated and Unknown count the (declared resource, live check) pairs
	// the checks could and could not evaluate. Unknown is not clean: those
	// checks need a value the configuration does not settle.
	Evaluated, Unknown int
}

// Scan parses every Terraform file (name → content) and runs the live checks
// and the bespoke rules, returning the issues in a stable order (by file,
// then resource, then rule).
func Scan(files map[string]string) Result {
	resources, parseErrors := Parse(files)
	p := EvaluatePosture(Translate(resources))
	issues := p.Issues
	for _, r := range resources {
		if r.Mode != "resource" {
			continue
		}
		for _, rule := range bespokeRules {
			issues = append(issues, rule(r)...)
		}
	}
	sort.Slice(issues, func(i, j int) bool {
		a, b := issues[i], issues[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		return a.RuleID < b.RuleID
	})
	return Result{Issues: issues, ParseErrors: parseErrors, Evaluated: p.Evaluated, Unknown: p.Unknown}
}
