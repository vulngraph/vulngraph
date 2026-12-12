package mcp

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/executor"
)

// fakeAgentWork records calls and runs Execute's RunFunc on a fixed approved
// proposal, so the tool's request to the executor can be inspected.
type fakeAgentWork struct {
	AgentWork
	proposed agentwork.NewProposal
	proposal agentwork.Proposal
	err      error
}

func (f *fakeAgentWork) Propose(_ context.Context, in agentwork.NewProposal) (agentwork.Proposal, error) {
	f.proposed = in
	return agentwork.Proposal{ID: "p1", Plan: "stop i-1", Status: agentwork.StatusPending}, f.err
}

func (f *fakeAgentWork) Execute(ctx context.Context, _ string, run agentwork.RunFunc) (agentwork.Proposal, executor.ExecutionResult, error) {
	if f.err != nil {
		return agentwork.Proposal{}, executor.ExecutionResult{}, f.err
	}
	res, err := run(ctx, f.proposal, executor.StoredApproval{ApproverID: "u-alice", PlanHash: "h", AuthorityVersion: 2})
	p := f.proposal
	p.Status = agentwork.StatusExecuted
	return p, res, err
}

type fakeApproved struct {
	req      executor.ExecutionRequest
	approval executor.StoredApproval
	err      error
}

func (f *fakeApproved) ExecuteApproved(_ context.Context, req executor.ExecutionRequest, a executor.StoredApproval) (executor.ExecutionResult, error) {
	f.req, f.approval = req, a
	return executor.ExecutionResult{Detail: "stopped"}, f.err
}

func agentToolCall(name, args string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}`
}

func TestProposeFix_PassesTheFixThrough(t *testing.T) {
	work := &fakeAgentWork{}
	resp := rpcCtx(t, adminCtx(), newHandler().WithAgentWork(work, nil), agentToolCall("propose_fix",
		`{"connector_id":"c1","action":"ec2_stop","params":{"instance_id":"i-1","n":7},"rationale":"exposed","finding_id":"f1"}`))
	require.Nil(t, resp.Error)
	require.Equal(t, agentwork.NewProposal{ConnectorID: "c1", Action: "ec2_stop", Params: map[string]string{"instance_id": "i-1"},
		Rationale: "exposed", FindingID: "f1"}, work.proposed, "a non-string param is dropped, not coerced")
}

// execute_proposal hands the executor exactly the approved proposal, with
// RequireGrant and the stored approval, and no token of its own.
func TestExecuteProposal_RunsOnTheStoredApproval(t *testing.T) {
	work := &fakeAgentWork{proposal: agentwork.Proposal{ID: "p1", ConnectorID: "c1", Action: "ec2_stop",
		Params: map[string]string{"instance_id": "i-1"}, Rationale: "exposed", ApprovalExpiresAt: time.Now().Add(time.Hour)}}
	exec := &fakeApproved{}
	resp := rpcCtx(t, adminCtx(), newHandler().WithAgentWork(work, exec), agentToolCall("execute_proposal", `{"proposal_id":"p1"}`))
	require.Nil(t, resp.Error)
	require.Equal(t, executor.ExecutionRequest{ConnectorID: "c1", Action: executor.ActionEC2Stop,
		Params: map[string]string{"instance_id": "i-1"}, RequireGrant: true, Reason: "agent proposal p1: exposed"}, exec.req)
	require.Equal(t, "u-alice", exec.approval.ApproverID)
}

// Refusals reach the client with their reason: forbidden for what the
// credential may not do, invalid params for what the call can fix.
func TestAgentTools_MapRefusals(t *testing.T) {
	for _, c := range []struct {
		err  error
		code int
	}{
		{fmt.Errorf("Propose: %w", agentwork.ErrNeedsAgent), codeForbidden},
		{fmt.Errorf("Propose: %w: needs the admin role", agentwork.ErrForbidden), codeForbidden},
		{fmt.Errorf("Propose: %w: connector_id is required", agentwork.ErrInvalid), codeInvalidParams},
		{fmt.Errorf("Propose: %w: no execute_role_arn", agentwork.ErrNotRunnable), codeInvalidParams},
		{fmt.Errorf("Propose: %w", agentwork.ErrTooMany), codeInvalidParams},
	} {
		resp := rpcCtx(t, adminCtx(), newHandler().WithAgentWork(&fakeAgentWork{err: c.err}, nil),
			agentToolCall("propose_fix", `{"connector_id":"c1","action":"a","params":{},"rationale":"r"}`))
		require.NotNil(t, resp.Error, c.err)
		require.Equal(t, c.code, resp.Error.Code, c.err)
		require.NotContains(t, resp.Error.Message, "Propose:", "the internal call path is not shown")
	}
	resp := rpcCtx(t, adminCtx(), newHandler().WithAgentWork(&fakeAgentWork{err: fmt.Errorf("Execute: %w: expired", executor.ErrApprovalInvalid)}, &fakeApproved{}),
		agentToolCall("execute_proposal", `{"proposal_id":"p1"}`))
	require.NotNil(t, resp.Error)
	require.Equal(t, codeForbidden, resp.Error.Code)
}

func TestExecuteProposal_AbsentWithoutAnExecutor(t *testing.T) {
	h := newHandler().WithAgentWork(&fakeAgentWork{}, nil)
	_, ok := h.tools["execute_proposal"]
	require.False(t, ok)
	_, ok = h.tools["propose_fix"]
	require.True(t, ok)
}
