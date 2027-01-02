package demo

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const (
	publicRepo     = "acme-corp/community-tools"
	appID          = "demo:github:app:release-bot"
	installationID = "demo:github:installation:release-bot"
	grantID        = "demo:github:grant:release-bot:v1"
	workflowID     = "demo:github:workflow:community-review:v1"
	broadTokenID   = "demo:github:token:installation:v1"
	narrowTokenID  = "demo:github:token:current-repo:v1"
	reusableID     = "demo:github:workflow-reference:release"
	workflowPath   = ".github/workflows/review.yml"
)

// github supplies fictional observations and explicitly marked sample findings.
// It does not invoke the GitHub API or pretend the demo ran vulnerable code.
// The real detector's scope/coverage boundaries are tested in collect/github.
func (b *builder) github() {
	b.githubAsset(publicRepo, "github_repo", publicRepo, map[string]string{
		"full_name": publicRepo, "visibility": "public", "is_fork": "false", "default_branch": "main",
	})
	b.githubAsset(appID, "github_app", "Acme release bot", map[string]string{
		"app_id": "1001", "slug": "acme-release-bot", "app_visibility": "unknown",
		"owner": "acme-corp", "owner_type": "organization",
		"permissions": `{"contents":"write","metadata":"read"}`, "events": `["push"]`,
		"created_at": "2025-03-04T09:00:00Z", "updated_at": "2026-05-06T10:00:00Z", "external_url": "unknown",
	})
	grantMeta := map[string]string{
		"app_id": "1001", "installation_id": "2001", "account": "acme-corp",
		"repository_selection": "selected", "permissions": `{"contents":"write","metadata":"read"}`,
		"coverage": "observed", "membership_coverage": "complete", "suspended": "false",
		"target_type": "organization", "account_type": "organization", "events": `["push"]`,
		"created_at": "2025-03-05T09:00:00Z", "updated_at": "2026-05-06T10:00:00Z",
		"app_relationship": "first_party", "permissions_current": "true",
	}
	b.githubAsset(installationID, "github_app_installation", "Release bot @ Acme", grantMeta)
	b.githubAsset(grantID, "github_app_grant", "Release bot repository grant", grantMeta)
	b.githubAsset(workflowID, "github_workflow", publicRepo+"/"+workflowPath, map[string]string{
		"repo": publicRepo, "workflow_path": workflowPath, "coverage": "complete",
		"triggers": `["pull_request_target"]`, "credential_references": `["secrets.RELEASE_APP_KEY"]`,
		"evidence": "declaration", "execution": "unverified",
	})
	for _, token := range []struct{ id, scope, name, resolution string }{
		{broadTokenID, "installation", "Review job: installation-wide token", "installation"},
		{narrowTokenID, "current", "Review job: current-repository token", "resolved"},
	} {
		b.githubAsset(token.id, "github_app_token_scope", token.name, map[string]string{
			"repo": publicRepo, "workflow_path": workflowPath, "job": "review",
			"app_id": "1001", "scope": token.scope, "condition": "unconditional",
			"coverage": "complete", "resolution": token.resolution,
			"credential_references": `["secrets.RELEASE_APP_KEY"]`,
			"effective_permissions": `{"contents":"write","metadata":"read"}`,
			"evidence":              "declaration", "execution": "unverified",
		})
		b.githubEdge(workflowID, "github_workflow", token.id, "github_app_token_scope", "github_workflow_token", "declaration", token.scope, "unconditional")
	}
	b.githubAsset(reusableID, "github_workflow_reference", "acme-corp/build-tools/.github/workflows/release.yml@main", map[string]string{
		"repo": publicRepo, "target": "acme-corp/build-tools/.github/workflows/release.yml@main",
		"secrets": "inherit", "condition": "conditional", "coverage": "complete", "resolution": "declaration_only",
	})
	b.githubEdge(appID, "github_app", installationID, "github_app_installation", "github_app_installation", "observed_grant", "", "")
	b.githubEdge(installationID, "github_app_installation", grantID, "github_app_grant", "github_installation_grant", "observed_grant", "", "")
	for _, repo := range []string{publicRepo, repoName} {
		b.githubEdge(grantID, "github_app_grant", repo, "github_repo", "github_grant_repository", "observed_grant", "", "")
	}
	b.githubEdge(publicRepo, "github_repo", workflowID, "github_workflow", "github_workflow", "declaration", "", "")
	b.githubEdge(broadTokenID, "github_app_token_scope", grantID, "github_app_grant", "github_token_grant", "potential_path", "installation", "unconditional")
	b.githubEdge(narrowTokenID, "github_app_token_scope", publicRepo, "github_repo", "github_token_repository", "potential_path", "current", "unconditional")
	b.githubEdge(workflowID, "github_workflow", reusableID, "github_workflow_reference", "github_workflow_call", "declaration", "", "conditional")

	// The ordinary CIAccess rule joins this declaration to the existing cloud
	// role. The demo never inserts a successful federation/execution assertion.
	b.githubAsset("demo:github:cloud-declaration", "declared_ci_access", "Review workflow AWS role declaration", map[string]string{
		"repo": publicRepo, "workflow_id": workflowID, "workflow_path": workflowPath,
		"provider": "aws", "target_arn": roleWeb, "account_id": accountID,
		"condition": "unconditional", "coverage": "complete", "evidence": "declaration",
	})
	b.githubFinding(broadTokenID, "github_app_token_scope", "github-app-public-input-private-access",
		"Demo: untrusted-input workflow may expose App access to a private repository",
		"The fictional review job handles untrusted pull-request input and declares an installation-wide token with access to acme-corp/ai-gateway.")
	b.githubFinding(narrowTokenID, "github_app_token_scope", "github-app-key-untrusted-job",
		"Demo: narrowed token still leaves an App private key in an untrusted job",
		"The fictional current-repository token is narrowed, but the job also receives the App private-key reference. Token narrowing does not constrain that key.")
	b.githubFinding(workflowID, "github_workflow", "github-workflow-public-input-cloud-aws",
		"Demo: untrusted-input workflow declares access to a cloud role",
		"The fictional workflow declares the acme-web role. Its modeled permissions include an escalation path and secret access.")
}

func (b *builder) githubAsset(id, typ, name string, meta map[string]string) {
	meta["demo"] = "true"
	b.add(asset.Asset{ID: id, Type: typ, Name: name, Provider: asset.ProviderGitHub, Region: "global", Metadata: meta})
}

func (b *builder) githubEdge(src, srcType, dst, dstType, typ, evidence, scope, condition string) {
	permissions := ""
	if typ == "github_token_grant" || typ == "github_token_repository" {
		permissions = `{"contents":"write","metadata":"read"}`
	}
	b.edges = append(b.edges, asset.Edge{
		SrcID: src, SrcType: srcType, DstID: dst, DstType: dstType, EdgeType: typ,
		Properties: map[string]string{
			"evidence": evidence, "coverage": "complete", "execution": "unverified",
			"condition": condition, "scope": scope, "permissions": permissions,
		},
	})
}

func (b *builder) githubFinding(id, typ, check, title, description string) {
	b.findings = append(b.findings, finding.Finding{
		ID: "demo:" + check + ":" + id, Source: "supply_chain", Type: "potential_attack_path",
		Severity: finding.SeverityHigh, CheckID: check, Title: title,
		ResourceID: id, ResourceType: typ, ResourceName: publicRepo, Region: "global", DetectedAt: b.now,
		Description: description + " This is a synthetic sample finding, not a detector result from a live repository. Credential validity, trust, runtime conditions and successful execution are unverified.",
		Remediation: "Separate untrusted execution from credential-bearing jobs; narrow token repositories and permissions, and verify cloud trust and environment protections.",
		Metadata: map[string]string{
			"demo": "true", "repo": publicRepo, "source_visibility": "public",
			"workflow_path": workflowPath, "condition": "unconditional",
			"evidence": "potential_path", "execution": "unverified",
		},
	})
}
