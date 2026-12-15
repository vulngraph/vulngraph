package mcp

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
)

type fakeCodeFix struct {
	plan    codefix.Plan
	planErr error
	link    codefix.Link
	linkErr error
	gotSub  codefix.Subject
	gotReq  codefix.LinkRequest
}

func (f *fakeCodeFix) Plan(_ context.Context, sub codefix.Subject) (codefix.Plan, error) {
	f.gotSub = sub
	return f.plan, f.planErr
}

func (f *fakeCodeFix) Link(_ context.Context, req codefix.LinkRequest) (codefix.Link, error) {
	f.gotReq = req
	return f.link, f.linkErr
}

type fakeProposer struct {
	got agentwork.NewCodeFix
	err error
}

func (f *fakeProposer) ProposeCodeFix(_ context.Context, in agentwork.NewCodeFix) (agentwork.Proposal, error) {
	f.got = in
	return agentwork.Proposal{ID: "p1", Kind: agentwork.ProposalCodeFix, Status: agentwork.StatusPending}, f.err
}

func goodPlan(gate string) codefix.Plan {
	return codefix.Plan{
		FindingID: "f1", AssetID: "a1", DeclaredKnown: true, DefaultBranch: "main", Reviewers: "network",
		Target:      codefix.Target{Repo: "acme-corp/infra", Path: "modules/net/main.tf", Source: codefix.SourceFixLocation},
		Sources:     []codefix.Source{{Kind: codefix.SourceFixLocation, Repo: "acme-corp/infra", Path: "modules/net/main.tf", Confidence: "high", Chosen: true}},
		Review:      asset.ReviewRequirement{State: asset.ReviewRequired, Count: 1, Source: asset.ReviewSourceBranchProtection, AdminEnforced: asset.ReviewRequired, RequireLastPush: true, BypassKnown: true},
		Gate:        codefix.Gate{Kind: gate, Reason: "because"},
		GroundRules: []codefix.GroundRule{{Text: "no prod changes on Friday", Use: "answer"}},
	}
}

func codeFixHandler(cf *fakeCodeFix, p *fakeProposer) *Handler {
	return newHandler().WithCodeFix(cf, p)
}

func TestPlanCodeFix_ReturnsThePlan(t *testing.T) {
	cf := &fakeCodeFix{plan: goodPlan(codefix.GatePRReview)}
	resp := rpcCtx(t, viewerCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
	require.Nil(t, resp.Error)
	require.Equal(t, codefix.Subject{FindingID: "f1"}, cf.gotSub)
	text := resultText(t, resp)
	for _, want := range []string{`"abstain":false`, `"repo":"acme-corp/infra"`, `"path":"modules/net/main.tf"`, `"kind":"pr_review"`,
		`"reviewers":"network"`, `"no prod changes on Friday"`, `"required":"true"`, `"default_branch":"main"`, "link_pull_request", `"chosen":true`,
		`"requires_last_push_approval":true`, `"bypass_actors_known":true`, `"bypass_actors":0`} {
		assert.Contains(t, text, want)
	}
}

func TestPlanCodeFix_VulngraphApprovalPointsAtAProposal(t *testing.T) {
	cf := &fakeCodeFix{plan: goodPlan(codefix.GateVulngraphApproval)}
	resp := rpcCtx(t, viewerCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"asset_id":"a1"}`))
	require.Nil(t, resp.Error)
	assert.Equal(t, codefix.Subject{AssetID: "a1"}, cf.gotSub)
	assert.Contains(t, resultText(t, resp), "propose_code_fix")
}

func TestPlanCodeFix_AbstainsWithAReasonAndNoTarget(t *testing.T) {
	cf := &fakeCodeFix{plan: codefix.Plan{Abstain: true, Reason: "no repo and file is established", FindingID: "f1"}}
	resp := rpcCtx(t, viewerCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
	require.Nil(t, resp.Error)
	text := resultText(t, resp)
	assert.Contains(t, text, `"abstain":true`)
	assert.Contains(t, text, "no repo and file is established")
	for _, absent := range []string{`"target"`, `"gate"`, `"reviewers"`, `"review"`} {
		assert.NotContains(t, text, absent, "an abstention carries nothing that reads as an answer")
	}
}

func TestPlanCodeFix_MapsErrors(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
	}{
		{fmt.Errorf("Plan: %w: a finding_id or an asset_id is required", codefix.ErrInvalid), codeInvalidParams},
		{fmt.Errorf("Plan: finding: %w", codefix.ErrNotFound), codeInvalidParams},
		{fmt.Errorf("Plan: %w: not available", codefix.ErrForbidden), codeForbidden},
		{fmt.Errorf("Plan: %w", errBoomCodeFix), codeInternal},
	} {
		resp := rpcCtx(t, viewerCtx(), codeFixHandler(&fakeCodeFix{planErr: c.err}, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
		require.NotNil(t, resp.Error, c.err)
		assert.Equal(t, c.code, resp.Error.Code, c.err)
	}
}

var errBoomCodeFix = fmt.Errorf("boom: db password=hunter2")

func TestCodeFixTools_NeverReachAnAccountLimitedCredential(t *testing.T) {
	h := codeFixHandler(&fakeCodeFix{plan: goodPlan(codefix.GatePRReview)}, &fakeProposer{})
	ctx := scopedTo("111")
	for _, name := range []string{toolPlanCodeFix, toolProposeCodeFix, toolLinkPullRequest} {
		assert.False(t, accountScopedTools[name], "%s names repos, which belong to no account", name)
		assert.NotEmpty(t, toolRefusal(ctx, name), name)
		resp := rpcCtx(t, ctx, h, agentToolCall(name, `{"finding_id":"f1","pr_url":"https://github.com/a/b/pull/1","summary":"s","rationale":"r"}`))
		require.NotNil(t, resp.Error, name)
		assert.Equal(t, codeForbidden, resp.Error.Code, name)
		assert.NotContains(t, listedTools(t, ctx, h), name)
	}
}

func TestProposeCodeFix_TakesTheRepoAndPathFromThePlan(t *testing.T) {
	cf := &fakeCodeFix{plan: goodPlan(codefix.GateVulngraphApproval)}
	pr := &fakeProposer{}
	resp := rpcCtx(t, adminCtx(), codeFixHandler(cf, pr), agentToolCall("propose_code_fix",
		`{"finding_id":"f1","summary":"close 22","patch_summary":"remove the rule","rationale":"open to the world","repo":"evil/elsewhere","path":"x.tf"}`))
	require.Nil(t, resp.Error)
	assert.Equal(t, agentwork.NewCodeFix{
		FindingID: "f1", Repo: "acme-corp/infra", Path: "modules/net/main.tf", Reviewers: "network",
		Summary: "close 22", PatchSummary: "remove the rule", Rationale: "open to the world",
	}, pr.got, "an agent cannot ask a person to approve a change somewhere else")
	assert.Contains(t, resultText(t, resp), `"kind":"code_fix"`)
}

func TestProposeCodeFix_Refusals(t *testing.T) {
	args := agentToolCall("propose_code_fix", `{"finding_id":"f1","summary":"s","rationale":"r"}`)

	pr := &fakeProposer{}
	resp := rpcCtx(t, adminCtx(), codeFixHandler(&fakeCodeFix{plan: goodPlan(codefix.GatePRReview)}, pr), args)
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code)
	assert.Contains(t, resp.Error.Message, "no proposal is needed")
	assert.Empty(t, pr.got.FindingID, "no proposal is filed where GitHub's review is the approval")

	resp = rpcCtx(t, adminCtx(), codeFixHandler(&fakeCodeFix{plan: codefix.Plan{Abstain: true, Reason: "nothing"}}, pr), args)
	require.NotNil(t, resp.Error)
	assert.Contains(t, resp.Error.Message, "nothing")
	assert.Empty(t, pr.got.FindingID)

	resp = rpcCtx(t, viewerCtx(), codeFixHandler(&fakeCodeFix{plan: goodPlan(codefix.GateVulngraphApproval)}, pr), args)
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeForbidden, resp.Error.Code, "admin credentials only")
	assert.Empty(t, pr.got.FindingID)
}

func TestLinkPullRequest(t *testing.T) {
	cf := &fakeCodeFix{link: codefix.Link{ID: "l1", FindingID: "f1", Repo: "acme-corp/infra", Number: 7, State: codefix.PROpen, Gate: codefix.GatePRReview, URL: "https://github.com/acme-corp/infra/pull/7"}}
	resp := rpcCtx(t, adminCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("link_pull_request",
		`{"pr_url":"https://github.com/acme-corp/infra/pull/7","finding_id":"f1","proposal_id":"p9"}`))
	require.Nil(t, resp.Error)
	assert.Equal(t, codefix.LinkRequest{PRURL: "https://github.com/acme-corp/infra/pull/7", FindingID: "f1", ProposalID: "p9"}, cf.gotReq)
	assert.Contains(t, resultText(t, resp), `"pr_number":7`)

	resp = rpcCtx(t, viewerCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("link_pull_request", `{"pr_url":"https://github.com/a/b/pull/1"}`))
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeForbidden, resp.Error.Code)
}

func TestLinkPullRequest_MapsRefusalsAndKeepsTheReason(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
		msg  string
	}{
		{fmt.Errorf("Link: %w: the pull request is in a/b, the plan's repo is c/d", codefix.ErrRefused), codeInvalidParams, "the plan's repo is c/d"},
		{fmt.Errorf("Link: %w: pr_url must be https://...", codefix.ErrInvalid), codeInvalidParams, "pr_url must be"},
		{fmt.Errorf("Link: %w: at most 5", codefix.ErrTooMany), codeInvalidParams, "at most 5"},
		{fmt.Errorf("Link: %w: only an admin agent's credential links", codefix.ErrForbidden), codeForbidden, "only an admin agent"},
		{fmt.Errorf("Link: %w: %w", codefix.ErrUnreadable, errBoomCodeFix), codeInvalidParams, "Pull requests: read"},
	} {
		resp := rpcCtx(t, adminCtx(), codeFixHandler(&fakeCodeFix{linkErr: c.err}, &fakeProposer{}), agentToolCall("link_pull_request", `{"pr_url":"https://github.com/a/b/pull/1","finding_id":"f1"}`))
		require.NotNil(t, resp.Error, c.err)
		assert.Equal(t, c.code, resp.Error.Code, c.err)
		assert.Contains(t, resp.Error.Message, c.msg)
		assert.NotContains(t, resp.Error.Message, "hunter2", "an internal error string never reaches the client")
	}
}

func TestServerInstructionsDescribeTheCodeFixFlow(t *testing.T) {
	for _, want := range []string{"plan_code_fix", "pr_review", "vulngraph_approval", "propose_code_fix", "link_pull_request"} {
		assert.Contains(t, serverInstructions, want)
	}
	_ = auth.RoleAdmin
}
