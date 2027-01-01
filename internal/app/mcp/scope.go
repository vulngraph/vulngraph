package mcp

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// accountScopedTools are the tools that honour an account limit
// (estatescope): each reads only the caller's accounts or touches data that
// belongs to no account. A credential limited to some accounts may call
// these and no other, so a tool added later stays closed to it until it is
// made to honour the limit and listed here.
var accountScopedTools = map[string]bool{
	// The graph engine hides every node outside the accounts.
	"run_cypher": true,
	// Schema and examples hold no estate data.
	toolValidateCypher:   true,
	toolGetGraphSchema:   true,
	toolListGraphExample: true,
	// Skills hold no estate data; get_skill honours the credential's skill allowlist.
	toolListSkills: true,
	toolGetSkill:   true,
	// Filtered to the accounts' assets.
	"search_assets": true,
	"list_findings": true,
	// Filtered to the accounts' assets; rows carry no owner or footprint and
	// the page no ranking count, which span every account (a truncation bit
	// remains, no ids).
	"list_assets":          true,
	"get_asset_context":    true,
	"get_context_bundle":   true,
	"trace_paths":          true,
	"check_assertions":     true,
	"get_context_coverage": true,
	"diff_scope":           true,
	// Events are filtered to the accounts' assets.
	"list_drift_events": true,
	// Changes outside the accounts are dropped before anything is counted.
	toolSummarizeDrift: true,
	// Every claim it returns passed note.Visible for the caller; one outside the
	// accounts is neither listed nor counted nor hinted at.
	toolSearchKnowledge: true,
	// A subject, an asset or a finding the credential cannot see is refused like
	// one that does not exist; a proposal is read back only by its author, and
	// the answer says nothing of other claims.
	toolProposeKnowledge: true,
	// The agent's own proposals, reviews and queue; a change is proposed and
	// carried out only in one of its accounts (agentwork.planInScope).
	"propose_fix":            true,
	"revise_proposal":        true,
	"withdraw_proposal":      true,
	"get_proposal":           true,
	"list_my_proposals":      true,
	"request_second_opinion": true,
	"submit_review":          true,
	"get_agent_queue":        true,
	"claim_work_item":        true,
	"complete_work_item":     true,
	"release_work_item":      true,
	"execute_proposal":       true,
}

// credentialLimits returns the limits of the machine credential the request
// authenticated with; zero for a session.
func credentialLimits(ctx context.Context) auth.CredentialLimits {
	k, ok := auth.APIKeyFromContext(ctx)
	if !ok {
		return auth.CredentialLimits{}
	}
	return k.Limits
}

// toolRefusal says why the caller may not call the tool, or "" when it may.
func toolRefusal(ctx context.Context, name string) string {
	if !credentialLimits(ctx).AllowsTool(name) {
		return "this credential is not allowed to call " + name
	}
	scope, scoped := estatescope.From(ctx)
	switch {
	case !scoped:
		return ""
	case len(scope.Accounts()) == 0:
		// A filter of no accounts would read as no filter at all.
		return "this credential is limited to no accounts"
	case !accountScopedTools[name]:
		return name + " cannot be limited to this credential's accounts, so a credential limited to some accounts cannot call it"
	}
	return ""
}

// inScope reports whether an account-limited caller may see something of
// the account; an unlimited caller sees every account.
func inScope(ctx context.Context, account string) bool {
	scope, ok := estatescope.From(ctx)
	return !ok || scope.Has(account)
}

// scopeFilter returns inScope bound to ctx for an account-limited caller,
// or nil for an unlimited one. A nil filter matters: a set filter also
// withholds every change with no account (a GitHub repository's), which an
// unlimited caller must see.
func scopeFilter(ctx context.Context) func(string) bool {
	if _, ok := estatescope.From(ctx); !ok {
		return nil
	}
	return func(account string) bool { return inScope(ctx, account) }
}

// scopeAccounts returns the accounts an account-limited caller is limited
// to, or nil for an unlimited caller.
func scopeAccounts(ctx context.Context) []string {
	if scope, ok := estatescope.From(ctx); ok {
		return scope.Accounts()
	}
	return nil
}

// errOutOfScope answers a read of something outside the caller's accounts
// the way a read of something absent is answered, so it reveals nothing.
func errOutOfScope(kind, id string) error {
	return fmt.Errorf("%w: no %s %q among this credential's accounts", errInvalidParams, kind, id)
}

// errNotFound answers a read of an id that does not exist.
func errNotFound(kind, id string) error {
	return fmt.Errorf("%w: no %s %q", errInvalidParams, kind, id)
}

// IsTool reports whether name is a registered tool: what a credential's
// tool limit may list.
func (h *Handler) IsTool(name string) bool {
	_, ok := h.tools[name]
	return ok
}
