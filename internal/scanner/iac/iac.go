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

import (
	"context"
	"sort"
	"strings"
)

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
	// Undecided names each (resource, check) pair a check could not
	// evaluate. A stored finding for one is neither raised again nor fixed.
	Undecided []IssueKey
	// Truncated reports that the scan stopped early (Parsed.Truncated): its
	// silence about anything is not evidence.
	Truncated bool
}

// IssueKey names one (resource, rule) pair.
type IssueKey struct {
	Resource, RuleID string
}

// ScanOptions change how a scan reads the configuration.
type ScanOptions struct {
	// VariablesUnknown makes every input variable unknown, whatever its
	// default or variable file says. A partial scan sets it: a module scanned
	// without the module that calls it would otherwise read its variables as
	// a root module does, from defaults its caller may override.
	VariablesUnknown bool
}

// Scan parses every Terraform file (name → content) and runs the live checks
// and the bespoke rules, returning the issues in a stable order (by file,
// then resource, then rule).
func Scan(ctx context.Context, files map[string]string) Result {
	return ScanWith(ctx, files, ScanOptions{})
}

// ScanWith is Scan with options.
func ScanWith(ctx context.Context, files map[string]string, opts ScanOptions) Result {
	tf, cfn := splitCloudFormation(files)
	parsed := parse(ctx, tf, opts)
	parsed.Resources = append(parsed.Resources, cfn...)
	p := EvaluatePosture(Translate(parsed.Resources))
	issues := p.Issues
	for _, r := range parsed.Resources {
		if r.Mode != "resource" {
			continue
		}
		for _, rule := range bespokeRules {
			found, undecided := rule.run(r)
			issues = append(issues, found...)
			if undecided {
				p.Undecided = append(p.Undecided, IssueKey{Resource: r.ResourceKey(), RuleID: rule.id})
				p.Unknown++
			}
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
	return Result{Issues: issues, ParseErrors: parsed.ParseErrors, Evaluated: p.Evaluated, Unknown: p.Unknown,
		Undecided: p.Undecided, Truncated: parsed.Truncated}
}

// splitCloudFormation separates the CloudFormation templates from the files
// the Terraform parser reads, returning the templates' resources.
func splitCloudFormation(files map[string]string) (rest map[string]string, resources []Resource) {
	rest = make(map[string]string, len(files))
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !IsTerraformFile(name) && IsCloudFormationCandidate(name) {
			if rs, ok := ParseCloudFormation(name, files[name]); ok {
				resources = append(resources, rs...)
				continue
			}
		}
		rest[name] = files[name]
	}
	return rest, resources
}

// IsCloudFormationCandidate names the files worth parsing as a template: YAML or JSON
// whose name says so, or a CDK synth output.
func IsCloudFormationCandidate(name string) bool {
	low := strings.ToLower(name)
	if !strings.HasSuffix(low, ".yaml") && !strings.HasSuffix(low, ".yml") && !strings.HasSuffix(low, ".json") && !strings.HasSuffix(low, ".template") {
		return false
	}
	base := low[strings.LastIndex(low, "/")+1:]
	return strings.Contains(base, "template") || strings.Contains(base, "cloudformation") ||
		strings.Contains(low, "cloudformation/") || strings.Contains(low, "cfn/") || strings.Contains(low, "cdk.out/")
}
