package agentwork

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// codeFixRepo stores what the service hands it and fails the test on any other
// storage call, in particular StartExecution.
type codeFixRepo struct {
	Repo
	t        *testing.T
	stored   []Proposal
	decision Decision
	notice   NewWorkItem
}

func (r *codeFixRepo) InsertProposal(_ context.Context, p Proposal, now time.Time, _ int) (Proposal, error) {
	p.Status, p.CreatedAt = StatusPending, now
	r.stored = append(r.stored, p)
	return p, nil
}

func (r *codeFixRepo) GetProposal(_ context.Context, id string) (Proposal, error) {
	for _, p := range r.stored {
		if p.ID == id {
			return p, nil
		}
	}
	return Proposal{}, ErrNotFound
}

func (r *codeFixRepo) InsertRevision(_ context.Context, oldID string, next Proposal, now time.Time) (Proposal, error) {
	for i := range r.stored {
		if r.stored[i].ID == oldID {
			r.stored[i].Status = StatusSuperseded
		}
	}
	next.Status, next.CreatedAt = StatusPending, now
	r.stored = append(r.stored, next)
	return next, nil
}

func (r *codeFixRepo) Decide(_ context.Context, id string, d Decision, notice NewWorkItem, _, now time.Time) (Proposal, error) {
	r.decision, r.notice = d, notice
	for i := range r.stored {
		if r.stored[i].ID == id {
			r.stored[i].Status, r.stored[i].DecidedAt, r.stored[i].ApprovalExpiresAt = d.Status, now, d.ApprovalExpiresAt
			return r.stored[i], nil
		}
	}
	return Proposal{}, ErrNotFound
}

func (r *codeFixRepo) StartExecution(context.Context, string, time.Time) (Proposal, error) {
	r.t.Fatal("a code_fix proposal must never reach StartExecution")
	return Proposal{}, nil
}

// panicPlanner fails the test if the executor is asked about a code fix.
type panicPlanner struct {
	t           *testing.T
	approverErr error
}

func (p panicPlanner) DescribePlan(context.Context, string, executor.Action, map[string]string) (executor.PlanPreview, error) {
	p.t.Fatal("a code_fix proposal names no connector or action: the executor must not be asked about it")
	return executor.PlanPreview{}, nil
}

func (p panicPlanner) CheckApprover(auth.User) error { return p.approverErr }

func someFix() NewCodeFix {
	return NewCodeFix{
		FindingID: "f-1", Repo: "acme-corp/infra", Path: "modules/net/main.tf", Reviewers: "@acme/network",
		Summary: "Close port 22 on the bastion security group", PatchSummary: "Remove the 0.0.0.0/0 ingress rule.", Rationale: "the rule is open to the internet",
	}
}

func newCodeFixService(t *testing.T) (*Service, *codeFixRepo) {
	repo := &codeFixRepo{t: t}
	return NewService(repo, panicPlanner{t: t}), repo
}

func TestProposeCodeFix_StoresAPlanThatRunsNothing(t *testing.T) {
	svc, repo := newCodeFixService(t)
	p, err := svc.ProposeCodeFix(agentKey(auth.RoleAdmin, "admin"), someFix())
	require.NoError(t, err)
	assert.Equal(t, ProposalCodeFix, p.Kind)
	assert.Equal(t, CodeFixAction, p.Action)
	assert.Empty(t, p.ConnectorID, "a code fix names no connector")
	assert.False(t, p.Destructive)
	assert.Equal(t, "acme-corp/infra", p.Params[ParamRepo])
	assert.Equal(t, "modules/net/main.tf", p.Params[ParamPath])
	assert.Equal(t, "Open a pull request in acme-corp/infra to change modules/net/main.tf: Close port 22 on the bastion security group", p.Plan)
	assert.NotEmpty(t, p.PlanHash)
	require.Len(t, repo.stored, 1)
}

func TestProposeCodeFix_Refusals(t *testing.T) {
	svc, _ := newCodeFixService(t)
	good := agentKey(auth.RoleAdmin, "admin")
	s111, _ := estatescope.New([]string{"111"})

	_, err := svc.ProposeCodeFix(session(auth.RoleAdmin), someFix())
	require.ErrorIs(t, err, ErrNeedsAgent, "a person on a session files nothing as an agent")
	_, err = svc.ProposeCodeFix(agentKey(auth.RoleAnalyst, "write"), someFix())
	require.ErrorIs(t, err, ErrForbidden, "admin agents only")
	_, err = svc.ProposeCodeFix(estatescope.With(good, s111), someFix())
	require.ErrorIs(t, err, ErrForbidden, "a repo belongs to no account: an account-limited credential is refused")

	for name, mutate := range map[string]func(*NewCodeFix){
		"no finding":          func(f *NewCodeFix) { f.FindingID = "" },
		"no repo":             func(f *NewCodeFix) { f.Repo = "" },
		"repo not owner/name": func(f *NewCodeFix) { f.Repo = "infra" },
		"repo with a url":     func(f *NewCodeFix) { f.Repo = "https://github.com/acme-corp/infra" },
		"no summary":          func(f *NewCodeFix) { f.Summary = " " },
		"long summary":        func(f *NewCodeFix) { f.Summary = string(make([]rune, MaxSummaryRunes+1)) },
		"summary two lines":   func(f *NewCodeFix) { f.Summary = "a\nb" },
		"bidi in the path":    func(f *NewCodeFix) { f.Path = "a\u202eb.tf" },
		"no path":             func(f *NewCodeFix) { f.Path = "" },
		"path is the root":    func(f *NewCodeFix) { f.Path = "/" },
		"path is dot-slash":   func(f *NewCodeFix) { f.Path = "./" },
		"path climbs out":     func(f *NewCodeFix) { f.Path = "a/../.." },
		"long patch summary":  func(f *NewCodeFix) { f.PatchSummary = string(make([]rune, MaxPatchSummaryRunes+1)) },
		"no rationale":        func(f *NewCodeFix) { f.Rationale = "" },
		"bad work item":       func(f *NewCodeFix) { f.WorkItemID = "x" },
	} {
		in := someFix()
		mutate(&in)
		_, err := svc.ProposeCodeFix(good, in)
		require.ErrorIs(t, err, ErrInvalid, name)
	}
}

func TestDecide_ApprovesACodeFixWithoutAskingTheExecutor(t *testing.T) {
	svc, repo := newCodeFixService(t)
	_, err := svc.ProposeCodeFix(agentKey(auth.RoleAdmin, "admin"), someFix())
	require.NoError(t, err)
	repo.stored[0].ID = someID

	got, err := svc.Decide(session(auth.RoleAdmin), someID, StatusApproved, "")
	require.NoError(t, err)
	assert.Equal(t, StatusApproved, got.Status)
	assert.False(t, repo.decision.ApprovalExpiresAt.IsZero())
	assert.Equal(t, KindProposalDecided, repo.notice.Kind)
	assert.Contains(t, repo.notice.Instructions, "open the pull request")
	assert.Contains(t, repo.notice.Instructions, "link_pull_request")
	assert.NotContains(t, repo.notice.Instructions, "execute_proposal", "an approved code fix is never carried out with execute_proposal")
}

func TestDecide_ACodeFixKeepsTheTwoPersonRules(t *testing.T) {
	repo := &codeFixRepo{t: t}
	svc := NewService(repo, panicPlanner{t: t})
	_, err := svc.ProposeCodeFix(agentKey(auth.RoleAdmin, "admin"), someFix())
	require.NoError(t, err)
	repo.stored[0].ID = someID

	// The proposer's owner is "u-owner"; a person with the same id decides nothing.
	owner := auth.ContextWithUser(context.Background(), auth.User{ID: "u-owner", Role: auth.RoleAdmin, AuthorityVersion: 1})
	_, err = svc.Decide(owner, someID, StatusApproved, "")
	require.ErrorIs(t, err, ErrOwnProposal)

	_, err = svc.Decide(agentKey(auth.RoleAdmin, "admin"), someID, StatusApproved, "")
	require.ErrorIs(t, err, ErrNeedsPerson, "an agent credential never decides")

	young := NewService(repo, panicPlanner{t: t, approverErr: executor.ErrApprovalInvalid})
	_, err = young.Decide(session(auth.RoleAdmin), someID, StatusApproved, "")
	require.ErrorIs(t, err, ErrForbidden, "an admin too new to approve a cloud change does not approve this either")

	_, err = svc.Decide(session(auth.RoleAdmin), someID, StatusDenied, "")
	require.ErrorIs(t, err, ErrInvalid, "a denial needs a reason")
}

// TestExecute_RefusesACodeFixProposal is the ADR 107 no-execute rule: an
// approved code_fix proposal never reaches the run function, the executor, or
// storage's StartExecution.
func TestExecute_RefusesACodeFixProposal(t *testing.T) {
	svc, repo := newCodeFixService(t)
	_, err := svc.ProposeCodeFix(agentKey(auth.RoleAdmin, "admin"), someFix())
	require.NoError(t, err)
	repo.stored[0].ID, repo.stored[0].Status = someID, StatusApproved
	repo.stored[0].ApprovalExpiresAt = time.Now().Add(time.Hour)

	_, _, err = svc.Execute(agentKey(auth.RoleAdmin, "admin"), someID, func(context.Context, Proposal, executor.StoredApproval) (executor.ExecutionResult, error) {
		t.Fatal("a code_fix proposal must never run")
		return executor.ExecutionResult{}, nil
	})
	require.ErrorIs(t, err, ErrWrongState)
	assert.Contains(t, err.Error(), "link_pull_request")
}

func TestRevise_ACodeFixKeepsItsRepoAndPath(t *testing.T) {
	svc, repo := newCodeFixService(t)
	_, err := svc.ProposeCodeFix(agentKey(auth.RoleAdmin, "admin"), someFix())
	require.NoError(t, err)
	repo.stored[0].ID = someID

	next, err := svc.Revise(agentKey(auth.RoleAdmin, "admin"), someID, NewProposal{
		Rationale: "reviewer asked for a narrower change",
		Params:    map[string]string{ParamSummary: "Narrow the ingress rule to the VPN range", "repo": "evil/elsewhere", "path": "other.tf"},
	})
	require.NoError(t, err)
	assert.Equal(t, 2, next.Revision)
	assert.Equal(t, someID, next.SupersedesID)
	assert.Equal(t, "acme-corp/infra", next.Params[ParamRepo], "the repo is the plan's: a revision cannot move it")
	assert.Equal(t, "modules/net/main.tf", next.Params[ParamPath])
	assert.Equal(t, "Narrow the ingress rule to the VPN range", next.Params[ParamSummary])
	assert.Equal(t, StatusSuperseded, repo.stored[0].Status)
}

func TestGet_AnAccountLimitedAgentNeverSeesAnotherAgentsCodeFix(t *testing.T) {
	s111, _ := estatescope.New([]string{"111"})
	limited := estatescope.With(agentKey(auth.RoleAdmin, "admin"), s111)
	other := Proposal{ID: someID, Kind: ProposalCodeFix, Agent: "key:k9", Params: map[string]string{ParamRepo: "acme-corp/infra"}}
	_, err := NewService(refusingRepo{t: t, proposal: other}, planner{account: "111"}).Get(limited, someID)
	require.ErrorIs(t, err, ErrNotFound)
}

type codeFixListRepo struct {
	Repo
	rows []Proposal
}

func (r codeFixListRepo) ListProposals(context.Context, ProposalFilter) ([]Proposal, error) {
	return r.rows, nil
}

func TestList_AnAccountLimitedCredentialIsNotListedAnotherAgentsCodeFix(t *testing.T) {
	rows := []Proposal{
		{ID: "a", Kind: ProposalCloudAction, Agent: "key:k9"},
		{ID: "b", Kind: ProposalCodeFix, Agent: "key:k9", Params: map[string]string{ParamRepo: "acme-corp/infra"}},
		{ID: "c", Kind: ProposalCodeFix, Agent: "key:k1"},
	}
	svc := NewService(codeFixListRepo{rows: rows}, planner{})
	s111, _ := estatescope.New([]string{"111"})

	got, err := svc.List(estatescope.With(agentKey(auth.RoleAdmin, "admin"), s111), ProposalFilter{}, false)
	require.NoError(t, err)
	var ids []string
	for _, p := range got.Items {
		ids = append(ids, p.ID)
	}
	assert.ElementsMatch(t, []string{"a", "c"}, ids, "another agent's code fix, which names a repo, is not listed")

	got, err = svc.List(session(auth.RoleViewer), ProposalFilter{}, false)
	require.NoError(t, err)
	assert.Len(t, got.Items, 3, "people see every proposal")
}

func TestProposeCodeFix_StoresTheNormalisedPath(t *testing.T) {
	svc, repo := newCodeFixService(t)
	in := someFix()
	in.Path = "./modules//net/../net/main.tf/"
	p, err := svc.ProposeCodeFix(agentKey(auth.RoleAdmin, "admin"), in)
	require.NoError(t, err)
	assert.Equal(t, "modules/net/main.tf", p.Params[ParamPath])
	assert.Equal(t, "modules/net/main.tf", repo.stored[0].Params[ParamPath])
}

func TestNormalizeCodeFixPath(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "/": "", "./": "", ".": "", "..": "", "a/../..": "", " / ": "",
		"a/b.tf": "a/b.tf", "/a/b.tf": "a/b.tf", "./a/./b.tf/": "a/b.tf", "a/../b": "b", "../../etc/passwd": "etc/passwd",
	} {
		assert.Equal(t, want, NormalizeCodeFixPath(in), in)
	}
}
