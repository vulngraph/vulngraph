package iac

import "strings"

// bespokeRules are the rules no live check can raise on a declaration. Each
// fires only on a value it could statically read. The rules this file once
// held for security groups, RDS, EBS, KMS and IAM policies are covered by the
// live checks (posture.go) and were retired; see BespokeRuleIDs.
var bespokeRules = []bespokeRule{
	{id: "iac-tf-s3-public-acl", types: []string{"aws_s3_bucket", "aws_s3_bucket_acl"}, reads: []string{"acl"}, check: checkS3PublicACL},
	{id: "iac-tf-s3-public-access-block-disabled", types: []string{"aws_s3_bucket_public_access_block"},
		reads: []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}, check: checkS3PublicAccessBlockDisabled},
	{id: "iac-tf-instance-public-ip", types: []string{"aws_instance"}, reads: []string{"associate_public_ip_address"}, check: checkInstancePublicIP},
}

// bespokeRule is one rule over one Terraform resource. reads are the
// attributes it judges: when one of them is set but unresolved and the rule
// stays silent, the rule could not decide, and a stored finding of it must
// neither be raised again nor closed.
type bespokeRule struct {
	id    string
	types []string
	reads []string
	check func(Resource) []Issue
}

// run applies the rule to r, returning its issues, or undecided when it
// stayed silent on an attribute it could not read.
func (b bespokeRule) run(r Resource) (issues []Issue, undecided bool) {
	if !containsString(b.types, r.Type) {
		return nil, false
	}
	if issues = b.check(r); len(issues) > 0 {
		return issues, false
	}
	for _, attr := range b.reads {
		if r.Unknown[attr] {
			return nil, true
		}
	}
	return nil, false
}

// BespokeRuleIDs are the IDs the bespoke rules and the Dockerfile rules
// (dockerfile.go) raise. Together with the live check IDs they are every rule a scan can
// emit; a stored IaC finding under any other ID comes from a rule that was
// retired, not from code that was fixed.
var BespokeRuleIDs = map[string]bool{
	"iac-tf-s3-public-acl":                   true,
	"iac-tf-s3-public-access-block-disabled": true,
	"iac-tf-instance-public-ip":              true,
	ruleDockerRoot:                           true,
	ruleDockerAddURL:                         true,
	ruleDockerUnpinnedBase:                   true,
	ruleDockerPipeToShell:                    true,
	ruleDockerSecretEnv:                      true,
	ruleDockerSecretLiteral:                  true,
	ruleDockerInsecureTLS:                    true,
}

// Produces reports whether a scan can still raise ruleID: a bespoke rule or
// a live check.
func Produces(ruleID string) bool {
	if BespokeRuleIDs[ruleID] {
		return true
	}
	_, ok := registry().ByID(ruleID)
	return ok
}

func (r Resource) issue(rule, title, sev, detail, fix string) Issue {
	return Issue{RuleID: rule, Title: title, Severity: sev, Resource: r.ResourceKey(), File: r.File, Line: r.Line, Detail: detail, Fix: fix}
}

// checkS3PublicACL: the live public-read check needs the account's effective
// Block Public Access, which a declaration never shows, so a canned public
// ACL in code would otherwise raise only the low-severity ACL hygiene check.
func checkS3PublicACL(r Resource) []Issue {
	if r.Type != "aws_s3_bucket" && r.Type != "aws_s3_bucket_acl" {
		return nil
	}
	acl, ok := r.Attrs["acl"]
	if !ok || acl.Kind != "string" {
		return nil
	}
	if acl.Str == "public-read" || acl.Str == "public-read-write" {
		return []Issue{r.issue("iac-tf-s3-public-acl", "S3 bucket has a public ACL", SeverityHigh,
			"acl = \""+acl.Str+"\" grants public access to the bucket",
			"Set acl to \"private\" and manage access via bucket policy / access points.")}
	}
	return nil
}

// checkS3PublicAccessBlockDisabled: the live check reads the effective
// account-and-bucket setting, so a bucket-level block that code weakens is
// never raised by it.
func checkS3PublicAccessBlockDisabled(r Resource) []Issue {
	if r.Type != "aws_s3_bucket_public_access_block" {
		return nil
	}
	var weak []string
	for _, k := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
		if v, ok := r.Attrs[k]; ok && v.Kind == "bool" && !v.Bool {
			weak = append(weak, k)
		}
	}
	if len(weak) == 0 {
		return nil
	}
	return []Issue{r.issue("iac-tf-s3-public-access-block-disabled", "S3 public access block is weakened", SeverityHigh,
		"disabled: "+strings.Join(weak, ", "),
		"Set all four public-access-block settings to true unless a bucket is deliberately public.")}
}

// checkInstancePublicIP: the live check reads the instance's public IP, which
// exists only after launch.
func checkInstancePublicIP(r Resource) []Issue {
	if r.Type != "aws_instance" {
		return nil
	}
	if v, ok := r.Attrs["associate_public_ip_address"]; ok && v.Kind == "bool" && v.Bool {
		return []Issue{r.issue("iac-tf-instance-public-ip", "EC2 instance is assigned a public IP", SeverityLow,
			"associate_public_ip_address = true places the instance directly on the internet",
			"Place the instance in a private subnet behind a NAT/load balancer unless public exposure is required.")}
	}
	return nil
}
