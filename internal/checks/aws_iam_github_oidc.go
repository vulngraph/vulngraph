package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func awsIAMGitHubOIDCChecks() []Check {
	return []Check{awsGitHubOIDCUnscoped, awsGitHubOIDCWildcardRepo, awsGitHubOIDCWildcardRef, awsGitHubOIDCMissingAud}
}

var awsGitHubOIDCUnscoped = Check{
	ID: "aws-iam-github-oidc-unscoped-subject", Title: "GitHub OIDC role trust does not scope the subject",
	Description: "A GitHub Actions trust statement does not restrict the subject to a repository, allowing tokens from repositories across GitHub to assume this role subject to its other conditions.",
	Remediation: "Restrict the token.actions.githubusercontent.com:sub condition to the intended repository and protected branch or environment.",
	Type:        "exposure", Severity: finding.SeverityCritical, Provider: asset.ProviderAWS, AssetType: "iam_role",
	Violates: func(a asset.Asset) bool { return a.Metadata["github_oidc_unscoped_subject"] == "true" },
}
var awsGitHubOIDCWildcardRepo = Check{
	ID: "aws-iam-github-oidc-wildcard-repo", Title: "GitHub OIDC role trust allows a repository wildcard",
	Description: "A GitHub Actions trust statement matches multiple repository names, including newly created repositories matching the pattern.",
	Remediation: "Pin the subject to each intended repository and a protected branch or environment.",
	Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderAWS, AssetType: "iam_role",
	Violates: func(a asset.Asset) bool { return a.Metadata["github_oidc_wildcard_repo"] == "true" },
	EvidenceFor: func(a asset.Asset) map[string]string {
		return map[string]string{"github_oidc_subjects": a.Metadata["github_oidc_subjects"]}
	},
}
var awsGitHubOIDCWildcardRef = Check{
	ID: "aws-iam-github-oidc-wildcard-ref", Title: "GitHub OIDC role trust allows any repository ref",
	Description: "A GitHub Actions trust statement allows any subject for a repository, including branch and pull request workflows.",
	Remediation: "Restrict the subject to a protected branch or environment.",
	Type:        "exposure", Severity: finding.SeverityMedium, Provider: asset.ProviderAWS, AssetType: "iam_role",
	Violates: func(a asset.Asset) bool { return a.Metadata["github_oidc_wildcard_ref"] == "true" },
}
var awsGitHubOIDCMissingAud = Check{
	ID: "aws-iam-github-oidc-missing-aud", Title: "GitHub OIDC role trust does not pin the audience",
	Description: "A GitHub Actions trust statement does not restrict the token audience to sts.amazonaws.com.",
	Remediation: "Add a StringEquals condition for token.actions.githubusercontent.com:aud set to sts.amazonaws.com.",
	Type:        "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderAWS, AssetType: "iam_role",
	Violates: func(a asset.Asset) bool { return a.Metadata["github_oidc_missing_aud"] == "true" },
}
