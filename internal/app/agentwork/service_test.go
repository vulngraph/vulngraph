package agentwork

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// refusingRepo fails the test if a refused call reaches storage.
type refusingRepo struct {
	Repo
	t        *testing.T
	proposal Proposal
}

func (r refusingRepo) GetProposal(context.Context, string) (Proposal, error) { return r.proposal, nil }

func (r refusingRepo) GetWorkItem(context.Context, string) (WorkItem, error) {
	return WorkItem{}, ErrNotFound
}

type planner struct {
	err         error
	account     string
	destructive bool
	// approverErr is what CheckApprover says of every admin.
	approverErr error
}

func (p planner) DescribePlan(_ context.Context, _ string, a executor.Action, params map[string]string) (executor.PlanPreview, error) {
	if p.err != nil {
		return executor.PlanPreview{}, p.err
	}
	return executor.PlanPreview{Plan: string(a), PlanHash: executor.PlanFingerprint(string(a)), Params: params, Account: p.account, Destructive: p.destructive}, nil
}

func (p planner) CheckApprover(auth.User) error { return p.approverErr }

const someID = "6f1c9e1a-1b2c-4d5e-8f90-123456789abc"

func session(role auth.Role) context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u-person", Email: "p@example.com", Role: role, AuthorityVersion: 1})
}

func agentKey(role auth.Role, scope string) context.Context {
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-owner", Email: "o@example.com", Role: role, AuthorityVersion: 1})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "k1", UserID: "u-owner", Scope: scope})
}

// Each call is refused for the callers it is not for, before storage.
func TestCallerRules(t *testing.T) {
	svc := NewService(refusingRepo{t: t, proposal: Proposal{ID: someID, Agent: "key:k1", ProposedByUserID: "u-owner", Status: StatusPending}}, planner{})
	ctx := context.Background()
	for name, c := range map[string]struct {
		call func() error
		want error
	}{
		"propose on a session": {func() error { _, err := svc.Propose(session(auth.RoleAdmin), NewProposal{}); return err }, ErrNeedsAgent},
		"propose as analyst":   {func() error { _, err := svc.Propose(agentKey(auth.RoleAnalyst, "write"), NewProposal{}); return err }, ErrForbidden},
		"propose unidentified": {func() error { _, err := svc.Propose(ctx, NewProposal{}); return err }, ErrForbidden},
		"propose with inventory key": {func() error {
			_, err := svc.Propose(agentKey(auth.RoleAdmin, auth.ScopeInventory), NewProposal{})
			return err
		}, ErrForbidden},
		"decide on a key": {func() error {
			_, err := svc.Decide(agentKey(auth.RoleAdmin, "admin"), someID, StatusApproved, "")
			return err
		}, ErrNeedsPerson},
		"decide as analyst":   {func() error { _, err := svc.Decide(session(auth.RoleAnalyst), someID, StatusApproved, ""); return err }, ErrForbidden},
		"decide unknown":      {func() error { _, err := svc.Decide(session(auth.RoleAdmin), someID, "executed", ""); return err }, ErrInvalid},
		"deny without reason": {func() error { _, err := svc.Decide(session(auth.RoleAdmin), someID, StatusDenied, " "); return err }, ErrInvalid},
		"queue on a session":  {func() error { _, _, err := svc.Queue(session(auth.RoleAdmin), nil, 0); return err }, ErrNeedsAgent},
		"claim as viewer":     {func() error { _, err := svc.Claim(agentKey(auth.RoleViewer, "read"), someID); return err }, ErrForbidden},
		"create work on a key": {func() error {
			_, err := svc.CreateWork(agentKey(auth.RoleAdmin, "admin"), NewWorkItem{SubjectKind: SubjectFinding, SubjectID: "f", Title: "t"})
			return err
		}, ErrNeedsPerson},
		"create work as viewer": {func() error {
			_, err := svc.CreateWork(session(auth.RoleViewer), NewWorkItem{SubjectKind: SubjectFinding, SubjectID: "f", Title: "t"})
			return err
		}, ErrForbidden},
		"cancel work as analyst": {func() error { _, err := svc.CancelWork(session(auth.RoleAnalyst), someID); return err }, ErrForbidden},
		"review own proposal": {func() error {
			_, err := svc.RequestReview(agentKey(auth.RoleAdmin, "admin"), someID, "q", "key:k1")
			return err
		}, ErrOwnProposal},
		"review for another agent": {func() error {
			other := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), auth.User{ID: "u-x", Role: auth.RoleAdmin}), auth.APIKeyRecord{ID: "k9"})
			_, err := svc.RequestReview(other, someID, "q", "")
			return err
		}, ErrNotYours},
		"execute another agent's": {func() error {
			other := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), auth.User{ID: "u-x", Role: auth.RoleAdmin}), auth.APIKeyRecord{ID: "k9"})
			_, _, err := svc.Execute(other, someID, nil)
			return err
		}, ErrNotYours},
	} {
		require.ErrorIs(t, c.call(), c.want, name)
	}
}

// A person never decides a proposal their own credential made.
func TestDecide_RefusesTheProposersOwner(t *testing.T) {
	svc := NewService(refusingRepo{t: t, proposal: Proposal{ID: someID, Agent: "key:k1", ProposedByUserID: "u-person", Status: StatusPending}}, planner{})
	_, err := svc.Decide(session(auth.RoleAdmin), someID, StatusApproved, "")
	require.ErrorIs(t, err, ErrOwnProposal)
}

// A proposal the executor could never run is refused at submission, with the
// executor's reason.
func TestPropose_RefusesWhatCannotRun(t *testing.T) {
	svc := NewService(refusingRepo{t: t}, planner{err: errors.Join(executor.ErrNoExecutionRole, errors.New("connector c1 has no execute_role_arn"))})
	_, err := svc.Propose(agentKey(auth.RoleAdmin, "admin"), NewProposal{ConnectorID: "c1", Action: "ec2_stop", Rationale: "r"})
	require.ErrorIs(t, err, ErrNotRunnable)
	require.ErrorContains(t, err, "execute_role_arn")
}

func TestPropose_ValidatesFields(t *testing.T) {
	svc := NewService(refusingRepo{t: t}, planner{})
	for name, in := range map[string]NewProposal{
		"no connector":   {Action: "a", Rationale: "r"},
		"no action":      {ConnectorID: "c", Rationale: "r"},
		"no rationale":   {ConnectorID: "c", Action: "a"},
		"bad work item":  {ConnectorID: "c", Action: "a", Rationale: "r", WorkItemID: "x"},
		"NUL in a param": {ConnectorID: "c", Action: "a", Rationale: "r", Params: map[string]string{"k": "a\x00b"}},
		"long rationale": {ConnectorID: "c", Action: "a", Rationale: string(make([]rune, MaxRationaleRunes+1))},
	} {
		_, err := svc.Propose(agentKey(auth.RoleAdmin, "admin"), in)
		require.ErrorIs(t, err, ErrInvalid, name)
	}
}

// An agent identity's tokens change on every exchange, so the identity, not
// the token, names the agent.
func TestCallerNamesTheAgentIdentity(t *testing.T) {
	ctx := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), auth.User{ID: "u", Role: auth.RoleAdmin}),
		auth.APIKeyRecord{ID: "tok-1", AgentIdentityID: "ident-7"})
	c, err := callerFrom(ctx)
	require.NoError(t, err)
	assert.Equal(t, "identity:ident-7", c.agent)
	c, err = callerFrom(agentKey(auth.RoleAdmin, "admin"))
	require.NoError(t, err)
	assert.Equal(t, "key:k1", c.agent)
	assert.True(t, ValidAgentRef("identity:ident-7"))
	assert.False(t, ValidAgentRef("ident-7"))
}

func TestDecisionNotice(t *testing.T) {
	p := Proposal{ID: someID, Agent: "key:k1", Plan: "stop i-1"}
	exp := time.Date(2026, 12, 13, 1, 0, 0, 0, time.UTC)
	n := decisionNotice(p, Decision{Status: StatusApproved, DecidedBy: "alice@example.com", ApprovalExpiresAt: exp})
	assert.Equal(t, "key:k1", n.Assignee)
	assert.Equal(t, KindProposalDecided, n.Kind)
	assert.Contains(t, n.Instructions, "execute_proposal before 2026-12-13T01:00:00Z")
	n = decisionNotice(p, Decision{Status: StatusChangesRequested, DecidedBy: "alice@example.com", Reason: "drain first"})
	assert.Contains(t, n.Instructions, "drain first")
	assert.Contains(t, n.Instructions, "revise_proposal")
}

func TestEffectiveStatus(t *testing.T) {
	now := time.Now()
	assert.Equal(t, StatusExpired, Proposal{Status: StatusApproved, ApprovalExpiresAt: now}.EffectiveStatus(now))
	assert.Equal(t, StatusApproved, Proposal{Status: StatusApproved, ApprovalExpiresAt: now.Add(time.Second)}.EffectiveStatus(now))
	assert.Equal(t, WorkOpen, WorkItem{Status: WorkClaimed, ExpiresAt: now.Add(time.Hour), LeaseUntil: now}.EffectiveStatus(now))
	assert.Equal(t, StatusExpired, WorkItem{Status: WorkOpen, ExpiresAt: now}.EffectiveStatus(now))
}

// An agent limited to some accounts may propose and carry out a change only
// in one of them; a connector that names no account is refused too.
func TestAccountLimitedAgentStaysInItsAccounts(t *testing.T) {
	s111, _ := estatescope.New([]string{"111"})
	limited := estatescope.With(agentKey(auth.RoleAdmin, "admin"), s111)
	in := NewProposal{ConnectorID: "c1", Action: "ec2_stop", Rationale: "r"}
	for _, account := range []string{"222", ""} {
		svc := NewService(refusingRepo{t: t}, planner{account: account})
		_, err := svc.Propose(limited, in)
		require.ErrorIs(t, err, ErrForbidden, "account %q", account)
		if account != "" {
			assert.NotContains(t, err.Error(), account, "the refusal must not name the connector's account")
		}
	}

	own := Proposal{ID: someID, Agent: "key:k1", ConnectorID: "c1", Action: "ec2_stop", Status: StatusApproved}
	svc := NewService(refusingRepo{t: t, proposal: own}, planner{account: "222"})
	_, _, err := svc.Execute(limited, someID, func(context.Context, Proposal, executor.StoredApproval) (executor.ExecutionResult, error) {
		t.Fatal("a change outside the agent's accounts must not run")
		return executor.ExecutionResult{}, nil
	})
	require.ErrorIs(t, err, ErrForbidden, "the connector now points outside the agent's accounts")
	assert.NotContains(t, err.Error(), "222")
}

// The executor's out-of-scope reason quotes the connector's configured project;
// an account-limited agent gets the refusal without it, a person keeps it.
func TestOutsideConnectorScope_ReasonHiddenFromLimitedAgent(t *testing.T) {
	s111, _ := estatescope.New([]string{"111"})
	limited := estatescope.With(agentKey(auth.RoleAdmin, "admin"), s111)
	refusal := fmt.Errorf("%w: project_id \"guess\" is not the connector's project_id \"prod-secret-proj\"", executor.ErrOutsideConnectorScope)
	in := NewProposal{ConnectorID: "c1", Action: "gcp_disable_sa_key", Rationale: "r"}
	svc := NewService(refusingRepo{t: t}, planner{err: refusal})

	_, err := svc.Propose(limited, in)
	require.ErrorIs(t, err, ErrNotRunnable)
	assert.NotContains(t, err.Error(), "prod-secret-proj")

	_, err = svc.Propose(agentKey(auth.RoleAdmin, "admin"), in)
	require.ErrorIs(t, err, ErrNotRunnable)
	assert.Contains(t, err.Error(), "prod-secret-proj", "an unlimited caller keeps the reason")
}

// An account-limited agent reads another agent's proposal only when its
// change runs in one of its accounts; otherwise it reads as absent. Its own
// it always reads.
func TestGet_AccountLimitedAgentSeesOnlyItsAccountsProposals(t *testing.T) {
	s111, _ := estatescope.New([]string{"111"})
	limited := estatescope.With(agentKey(auth.RoleAdmin, "admin"), s111)
	other := Proposal{ID: someID, Agent: "key:k9", ConnectorID: "c2", Action: "ec2_stop"}

	_, err := NewService(refusingRepo{t: t, proposal: other}, planner{account: "222"}).Get(limited, someID)
	require.ErrorIs(t, err, ErrNotFound)
	_, err = NewService(refusingRepo{t: t, proposal: other}, planner{err: executor.ErrCapabilityMissing}).Get(limited, someID)
	require.ErrorIs(t, err, ErrNotFound, "a plan that no longer resolves reads as absent")
	got, err := NewService(refusingRepo{t: t, proposal: other}, planner{account: "111"}).Get(limited, someID)
	require.NoError(t, err)
	assert.Equal(t, someID, got.ID)

	own := Proposal{ID: someID, Agent: "key:k1"}
	_, err = NewService(refusingRepo{t: t, proposal: own}, planner{account: "222"}).Get(limited, someID)
	require.NoError(t, err, "its own proposal was checked when it made it")
	_, err = NewService(refusingRepo{t: t, proposal: other}, planner{account: "222"}).Get(agentKey(auth.RoleAdmin, "admin"), someID)
	require.NoError(t, err, "an unlimited agent reads any proposal")
}

// An MCP OAuth client is named by its grant, which outlives every token.
func TestCallerNamesTheOAuthGrant(t *testing.T) {
	ctx := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), auth.User{ID: "u", Role: auth.RoleAdmin}),
		auth.APIKeyRecord{ID: "grant-3", OAuthGrantID: "grant-3"})
	c, err := callerFrom(ctx)
	require.NoError(t, err)
	assert.Equal(t, "oauth:grant-3", c.agent)
	assert.True(t, ValidAgentRef("oauth:grant-3"))
	assert.False(t, ValidAgentRef("session:x"))
}
