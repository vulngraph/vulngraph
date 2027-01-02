package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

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

	tag        codefix.Tag
	tagErr     error
	gotTagFor  [2]string
	tagCalls   int
	precedents codefix.PrecedentSet
	gotCheck   [3]string
}

func (f *fakeCodeFix) Tag(_ context.Context, findingID, proposalID string) (codefix.Tag, error) {
	f.tagCalls++
	f.gotTagFor = [2]string{findingID, proposalID}
	return f.tag, f.tagErr
}

func (f *fakeCodeFix) PrecedentsFor(_ context.Context, checkID, repo, path string) codefix.PrecedentSet {
	f.gotCheck = [3]string{checkID, repo, path}
	return f.precedents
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

func TestPlanCodeFix_ReviewWarningsAndFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mutate        func(*asset.ReviewRequirement)
		want, warning string
		codeowners    string
	}{
		{"protected", func(*asset.ReviewRequirement) {}, codefix.GatePRReview, "", asset.CodeownersAbsent},
		{"bypass actors", func(r *asset.ReviewRequirement) { r.BypassCount = 2 }, codefix.GatePRReview, "2 bypass actor(s)", asset.CodeownersAbsent},
		{"admin enforcement unknown", func(r *asset.ReviewRequirement) { r.AdminEnforced = asset.ReviewUnknown }, codefix.GatePRReview, "admin may be able to merge without review", asset.CodeownersAbsent},
		{"bypass list unknown", func(r *asset.ReviewRequirement) { r.BypassKnown = false }, codefix.GateVulngraphApproval, "", asset.CodeownersAbsent},
		{"no stale protection", func(r *asset.ReviewRequirement) { r.RequireLastPush = false }, codefix.GateVulngraphApproval, "", asset.CodeownersAbsent},
		{"unknown review", func(r *asset.ReviewRequirement) { r.State = asset.ReviewUnknown }, codefix.GateVulngraphApproval, "", asset.CodeownersAbsent},
		{"review not required", func(r *asset.ReviewRequirement) { r.State = asset.ReviewNotRequired }, codefix.GateVulngraphApproval, "", asset.CodeownersAbsent},
		{"zero reviews", func(r *asset.ReviewRequirement) { r.Count = 0 }, codefix.GateVulngraphApproval, "", asset.CodeownersAbsent},
		{"unknown codeowners coverage", func(*asset.ReviewRequirement) {}, codefix.GateVulngraphApproval, "", asset.CodeownersUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := goodPlan(codefix.GatePRReview)
			tc.mutate(&p.Review)
			p.Gate = codefix.DecideGate(p.Review, tc.codeowners)
			resp := rpcCtx(t, viewerCtx(), codeFixHandler(&fakeCodeFix{plan: p}, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
			require.Nil(t, resp.Error)
			text := resultText(t, resp)
			assert.Contains(t, text, `"kind":"`+tc.want+`"`)
			if tc.warning != "" {
				assert.Contains(t, text, `"warnings":[`)
				assert.Contains(t, text, tc.warning)
				assert.Contains(t, text, "Open a pull request")
				assert.Contains(t, text, "Tell the human reviewer any gate warnings; do not merge")
			} else {
				assert.NotContains(t, text, `"warnings"`)
			}
			if tc.want == codefix.GateVulngraphApproval {
				assert.Contains(t, text, "propose_code_fix")
			}
		})
	}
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

func TestPlanViewCarriesTerraformContextAndConflicts(t *testing.T) {
	p := codefix.Plan{Abstain: true, MissingContext: []string{"fix_location_path"}, OwnershipConflict: "different team", Sources: []codefix.Source{{
		Kind: codefix.SourceFixLocation, Repo: "example/infra", Address: "aws_security_group.db", ModulePath: "module.net", ModuleSource: "registry/example/net",
	}}}
	v := planView(p)
	assert.Equal(t, "different team", v["ownership_conflict"])
	assert.Equal(t, []string{"fix_location_path"}, v["missing_context"])
	s := v["sources"].([]map[string]any)[0]
	assert.Equal(t, "aws_security_group.db", s["address"])
	assert.Equal(t, "module.net", s["module_path"])
	assert.Equal(t, "registry/example/net", s["module_source"])
	assert.NotContains(t, planView(codefix.Plan{}), "missing_context")
}

func TestPlanCodeFix_MapsErrors(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
	}{
		{fmt.Errorf("Plan: %w: a finding_id or an asset_id is required", codefix.ErrInvalid), codeInvalidParams},
		{fmt.Errorf("Plan: finding: %w", codefix.ErrNotFound), codeInvalidParams},
		{fmt.Errorf("Plan: %w: not available", codefix.ErrForbidden), codeForbidden},
		{fmt.Errorf("Plan: %w", errBoomCodeFix), 0},
	} {
		resp := rpcCtx(t, viewerCtx(), codeFixHandler(&fakeCodeFix{planErr: c.err}, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
		if c.code == 0 {
			requireToolError(t, resp)
			assert.NotContains(t, toolErrorText(t, resp), "hunter2")
			continue
		}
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
	require.NotNil(t, resp.Error)
	assert.Equal(t, codeInvalidParams, resp.Error.Code, "repo and path are not the agent's to choose")
	assert.Empty(t, pr.got.FindingID)

	resp = rpcCtx(t, adminCtx(), codeFixHandler(cf, pr), agentToolCall("propose_code_fix",
		`{"finding_id":"f1","summary":"close 22","patch_summary":"remove the rule","rationale":"open to the world"}`))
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

var someTag = codefix.Tag{Token: "abcdefghijklmnopqrstuvwxyz234567", Branch: "vulngraph/fix-sg-open-ssh-abcdefghij", ExpiresAt: time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)}

func TestPlanCodeFix_GivesAnAdminAgentItsTag(t *testing.T) {
	cf := &fakeCodeFix{plan: goodPlan(codefix.GatePRReview), tag: someTag}
	resp := rpcCtx(t, adminCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
	require.Nil(t, resp.Error)
	text := resultText(t, resp)
	assert.Equal(t, [2]string{"f1", ""}, cf.gotTagFor, "the tag is bound to the plan's finding, with no proposal")
	for _, want := range []string{`"branch":"vulngraph/fix-sg-open-ssh-abcdefghij"`, `Vulngraph-Fix: abcdefghijklmnopqrstuvwxyz234567`, "grants nothing", "body only, never in a commit message"} {
		assert.Contains(t, text, want)
	}
}

func TestPlanCodeFix_NoTagWhereItCannotBeUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		cf   *fakeCodeFix
		ctx  context.Context
		note bool
	}{
		"a plan that needs a person's approval": {&fakeCodeFix{plan: goodPlan(codefix.GateVulngraphApproval), tag: someTag}, adminCtx(), false},
		"an abstention":                         {&fakeCodeFix{plan: codefix.Plan{Abstain: true, Reason: "none", FindingID: "f1"}, tag: someTag}, adminCtx(), false},
		"a caller who may not link":             {&fakeCodeFix{plan: goodPlan(codefix.GatePRReview), tagErr: fmt.Errorf("x: %w", codefix.ErrForbidden)}, viewerCtx(), true},
		"a tag that could not be issued":        {&fakeCodeFix{plan: goodPlan(codefix.GatePRReview), tagErr: errors.New("db down")}, adminCtx(), true},
	} {
		t.Run(name, func(t *testing.T) {
			resp := rpcCtx(t, tc.ctx, codeFixHandler(tc.cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
			require.Nil(t, resp.Error)
			text := resultText(t, resp)
			assert.NotContains(t, text, `"tag":`)
			assert.NotContains(t, text, "abcdefghijklmnopqrstuvwxyz234567")
			assert.Equal(t, tc.note, strings.Contains(text, "tag_note"))
			assert.NotContains(t, text, "db down", "the cause stays in the log")
		})
	}
}

func TestProposeCodeFix_TheTagIsBoundToTheProposal(t *testing.T) {
	cf := &fakeCodeFix{plan: goodPlan(codefix.GateVulngraphApproval), tag: someTag}
	resp := rpcCtx(t, adminCtx(), codeFixHandler(cf, &fakeProposer{}),
		agentToolCall("propose_code_fix", `{"finding_id":"f1","summary":"close ssh","rationale":"open to the world"}`))
	require.Nil(t, resp.Error)
	assert.Equal(t, [2]string{"f1", "p1"}, cf.gotTagFor)
	assert.Contains(t, resultText(t, resp), "vulngraph/fix-sg-open-ssh-abcdefghij")

	cf = &fakeCodeFix{plan: goodPlan(codefix.GateVulngraphApproval), tagErr: errors.New("db down")}
	resp = rpcCtx(t, adminCtx(), codeFixHandler(cf, &fakeProposer{}),
		agentToolCall("propose_code_fix", `{"finding_id":"f1","summary":"close ssh","rationale":"open to the world"}`))
	require.Nil(t, resp.Error, "the proposal stands when the tag could not be issued")
	assert.Contains(t, resultText(t, resp), "tag_note")
}

func TestPlanCodeFix_PrecedentsAreLeads(t *testing.T) {
	when := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	cf := &fakeCodeFix{plan: goodPlan(codefix.GatePRReview), tagErr: codefix.ErrForbidden, precedents: codefix.PrecedentSet{
		Known: true,
		Items: []codefix.Precedent{
			{Channel: codefix.ChannelPR, Repo: "acme-corp/infra", Path: "modules/net", PRURL: "https://github.com/acme-corp/infra/pull/3", Files: []string{"modules/net/main.tf"}, FixedAt: when, SameRepo: true},
			{Channel: codefix.ChannelExecutor, Action: "aws.revoke_sg_ingress", FixedAt: when},
			{Channel: codefix.ChannelOutOfBand, FixedAt: when},
		},
		Channels: []codefix.ChannelCount{{Channel: codefix.ChannelPR, N: 4}, {Channel: codefix.ChannelExecutor, N: 1}},
	}}
	cf.plan.CheckID = "sg-open-ssh"
	resp := rpcCtx(t, viewerCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
	require.Nil(t, resp.Error)
	assert.Equal(t, [3]string{"sg-open-ssh", "acme-corp/infra", "modules/net/main.tf"}, cf.gotCheck, "looked up by check, repo and path")
	text := resultText(t, resp)
	for _, want := range []string{`"use":"lead"`, "previously fixed like this", "never an answer", "https://github.com/acme-corp/infra/pull/3",
		"modules/net/main.tf", "aws.revoke_sg_ingress", `"channel":"pr"`, `"channel":"executor"`, `"channel":"out_of_band"`, `"count":4`} {
		assert.Contains(t, text, want)
	}
}

func TestPlanCodeFix_UnreadPrecedentsAreUnknownNotNone(t *testing.T) {
	cf := &fakeCodeFix{plan: goodPlan(codefix.GatePRReview), tagErr: codefix.ErrForbidden, precedents: codefix.PrecedentSet{Reason: "precedents could not be read"}}
	resp := rpcCtx(t, viewerCtx(), codeFixHandler(cf, &fakeProposer{}), agentToolCall("plan_code_fix", `{"finding_id":"f1"}`))
	require.Nil(t, resp.Error)
	text := resultText(t, resp)
	assert.Contains(t, text, `"known":false`)
	assert.Contains(t, text, "precedents could not be read")
	assert.NotContains(t, text, `"items"`)
}

func TestPrecedentView_ScopeLimitedIsSaid(t *testing.T) {
	v := precedentView(codefix.PrecedentSet{Known: true, ScopeLimited: true})
	assert.Equal(t, true, v["scope_limited"])
	assert.Empty(t, v["items"])
}

func TestPrecedentView_EveryItemIsALead(t *testing.T) {
	v := precedentView(codefix.PrecedentSet{Known: true, Items: []codefix.Precedent{
		{Channel: codefix.ChannelPR}, {Channel: codefix.ChannelExecutor}, {Channel: codefix.ChannelOutOfBand},
	}})
	assert.Equal(t, "lead", v["use"])
	for _, it := range v["items"].([]map[string]any) {
		assert.Equal(t, "lead", it["use"], "never an answer")
	}
}
