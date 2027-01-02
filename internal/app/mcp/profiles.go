package mcp

import (
	"context"
	"slices"
)

// A profile narrows, and never grants, a credential's access. A tool in a
// profile is listed only when this handler registered it and the credential may
// call it.
var contextProfile = []string{
	"get_context_bundle", "trace_paths", "check_assertions", "diff_scope", "get_context_coverage",
	"get_asset_context", "get_finding_context", "search_assets", "list_findings", "list_skills", "get_skill", "run_cypher",
}

var triageExtra = []string{
	"investigate_resource", "get_alert_context", "plan_code_fix", "propose_code_fix", "link_pull_request", "propose_knowledge", "add_note", "report_incorrect",
	"live_aws_describe", "get_cloudtrail_events", "get_graph_schema", "validate_cypher", "list_graph_examples", "search_knowledge", "list_notes",
}

var developerProfile = []string{
	"list_findings", "get_finding_context", "get_asset_context", "get_context_bundle",
	"plan_code_fix", "propose_code_fix", "link_pull_request", "propose_knowledge",
	"search_assets", "list_skills", "get_skill",
}

// ProfileTools returns a copy of a named profile's allowlist. Full has no
// allowlist: it returns nil, true, meaning all registered tools (still subject
// to credential restrictions). An unknown profile returns nil, false.
func ProfileTools(profile string) ([]string, bool) {
	switch profile {
	case "full":
		return nil, true
	case "context":
		return slices.Clone(contextProfile), true
	case "triage":
		return append(slices.Clone(contextProfile), triageExtra...), true
	case "developer":
		return slices.Clone(developerProfile), true
	default:
		return nil, false
	}
}

type profileContextKey struct{}

func profileAllows(ctx context.Context, name string) bool {
	profile, _ := ctx.Value(profileContextKey{}).(string)
	if profile == "" || profile == "full" {
		return true
	}
	tools, ok := ProfileTools(profile)
	return ok && slices.Contains(tools, name)
}
