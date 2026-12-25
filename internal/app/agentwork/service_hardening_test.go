package agentwork

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// workRepo serves one proposal and a fixed set of work items, and records the
// decision and the calls that reach storage.
type workRepo struct {
	refusingRepo
	items   []WorkItem
	decided *Decision
	claimed bool
	stale   []string
}

func (r *workRepo) Decide(_ context.Context, _ string, d Decision, _ NewWorkItem, _, _ time.Time) (Proposal, error) {
	r.decided = &d
	p := r.proposal
	p.Status = d.Status
	return p, nil
}

func (r *workRepo) ListWorkForAgent(context.Context, string, []string, bool, time.Time, int) ([]WorkItem, error) {
	return append([]WorkItem(nil), r.items...), nil
}

func (r *workRepo) GetWorkItem(_ context.Context, id string) (WorkItem, error) {
	for _, w := range r.items {
		if w.ID == id {
			return w, nil
		}
	}
	return WorkItem{}, ErrNotFound
}

func (r *workRepo) Claim(_ context.Context, id, agent string, _ bool, _, _ time.Time) (WorkItem, error) {
	r.claimed = true
	w, err := r.GetWorkItem(context.Background(), id)
	w.ClaimedBy = agent
	return w, err
}

func (r *workRepo) Release(_ context.Context, id, _ string) (WorkItem, error) {
	return r.GetWorkItem(context.Background(), id)
}

func (r *workRepo) MarkStaleExecutions(context.Context, time.Time, time.Time) ([]string, error) {
	return r.stale, nil
}

type recordingAudit struct{ events []AuditEvent }

func (a *recordingAudit) RecordAudit(_ context.Context, e AuditEvent) error {
	a.events = append(a.events, e)
	return nil
}

func pendingEC2Stop() Proposal {
	return Proposal{ID: someID, Agent: "key:k9", ProposedByUserID: "u-owner", Status: StatusPending,
		ConnectorID: "c1", Action: "ec2_stop", PlanHash: executor.PlanFingerprint("ec2_stop")}
}

// An admin too new to approve is refused when they decide, not left to wait
// until the approval would count.
func TestDecide_RefusesAnApproverTooNewToApprove(t *testing.T) {
	repo := &workRepo{refusingRepo: refusingRepo{t: t, proposal: pendingEC2Stop()}}
	tooNew := fmt.Errorf("%w: the approving account has been an admin for 5m0s", executor.ErrApprovalInvalid)
	_, err := NewService(repo, planner{approverErr: tooNew}).Decide(session(auth.RoleAdmin), someID, StatusApproved, "")
	require.ErrorIs(t, err, ErrForbidden)
	require.ErrorContains(t, err, "admin for 5m0s")
	require.Nil(t, repo.decided, "nothing is stored")

	_, err = NewService(repo, planner{approverErr: tooNew}).Decide(session(auth.RoleAdmin), someID, StatusDenied, "not now")
	require.NoError(t, err, "a deny needs no tenure")
}

// Approving re-resolves the plan, and a plan that no longer reads as proposed
// is refused before anything is stored.
func TestDecide_RefusesAPlanThatChanged(t *testing.T) {
	p := pendingEC2Stop()
	p.PlanHash = executor.PlanFingerprint("ec2_stop [in AWS account 111111111111]")
	repo := &workRepo{refusingRepo: refusingRepo{t: t, proposal: p}}
	_, err := NewService(repo, planner{}).Decide(session(auth.RoleAdmin), someID, StatusApproved, "")
	require.ErrorIs(t, err, ErrWrongState)
	require.Nil(t, repo.decided)
}

// The queue stores a destructive approval for no longer than the executor
// will honour one.
func TestDestructiveApprovalTTLMatchesTheExecutor(t *testing.T) {
	require.Equal(t, executor.DestructiveApprovalTTL, DestructiveApprovalTTL)
}

// A destructive change's approval counts for at most DestructiveApprovalTTL,
// whatever the configured TTL; any other keeps the configured one.
func TestDecide_CapsADestructiveApproval(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		destructive bool
		want        time.Duration
	}{{true, DestructiveApprovalTTL}, {false, 48 * time.Hour}} {
		repo := &workRepo{refusingRepo: refusingRepo{t: t, proposal: pendingEC2Stop()}}
		svc := NewService(repo, planner{destructive: c.destructive}).WithApprovalTTL(48 * time.Hour)
		svc.now = func() time.Time { return now }
		_, err := svc.Decide(session(auth.RoleAdmin), someID, StatusApproved, "")
		require.NoError(t, err)
		require.NotNil(t, repo.decided)
		assert.Equal(t, now.Add(c.want), repo.decided.ApprovalExpiresAt, "destructive=%v", c.destructive)
	}
}

// A review item's title is the plan, so an account-limited agent neither sees
// nor claims one whose change runs outside its accounts, even addressed to it.
func TestQueue_AccountLimitedAgentSeesOnlyItsAccountsReviews(t *testing.T) {
	s111, _ := estatescope.New([]string{"111"})
	limited := estatescope.With(agentKey(auth.RoleAdmin, "admin"), s111)
	review := WorkItem{ID: "6f1c9e1a-1b2c-4d5e-8f90-0000000000a1", Kind: KindReview, SubjectKind: SubjectProposal,
		SubjectID: someID, Assignee: "key:k1", Status: WorkOpen, Title: "Second opinion: ec2_stop", ExpiresAt: time.Now().Add(time.Hour)}
	investigate := WorkItem{ID: "6f1c9e1a-1b2c-4d5e-8f90-0000000000a2", Kind: KindInvestigate, SubjectKind: SubjectFinding,
		SubjectID: "f1", Status: WorkOpen, ExpiresAt: time.Now().Add(time.Hour)}

	repo := &workRepo{refusingRepo: refusingRepo{t: t, proposal: pendingEC2Stop()}, items: []WorkItem{review, investigate}}
	out, full, err := NewService(repo, planner{account: "222"}).Queue(limited, nil, 0)
	require.NoError(t, err)
	require.Equal(t, []WorkItem{investigate}, out)
	require.False(t, full)
	// A read that reached its limit is full however many the scope dropped:
	// the queue may hold more the agent can see.
	out, full, err = NewService(repo, planner{account: "222"}).Queue(limited, nil, 2)
	require.NoError(t, err)
	require.Len(t, out, 1)
	require.True(t, full, "full counts the read, not what the scope kept")
	_, err = NewService(repo, planner{account: "222"}).Claim(limited, review.ID)
	require.ErrorIs(t, err, ErrNotFound)
	require.False(t, repo.claimed, "the claim never reaches storage")

	out, _, err = NewService(repo, planner{account: "111"}).Queue(limited, nil, 0)
	require.NoError(t, err)
	require.Len(t, out, 2, "in its accounts it sees the review")
	out, _, err = NewService(repo, planner{account: "222"}).Queue(agentKey(auth.RoleAdmin, "admin"), nil, 0)
	require.NoError(t, err)
	require.Len(t, out, 2, "an unlimited agent sees every review")
}

// Handing an item back and the sweep's outcome_unknown each leave an audit row.
func TestReleaseAndSweepAreAudited(t *testing.T) {
	held := WorkItem{ID: "6f1c9e1a-1b2c-4d5e-8f90-0000000000b1", Kind: KindInvestigate, Status: WorkClaimed, ClaimedBy: "key:k1"}
	repo := &workRepo{refusingRepo: refusingRepo{t: t}, items: []WorkItem{held}, stale: []string{someID}}
	audit := &recordingAudit{}
	svc := NewService(repo, planner{}).WithAudit(audit)

	_, err := svc.Release(agentKey(auth.RoleAnalyst, "write"), held.ID)
	require.NoError(t, err)
	require.NoError(t, svc.SweepStaleExecutions(context.Background()))

	require.Len(t, audit.events, 2)
	assert.Equal(t, AuditWorkRelease, audit.events[0].Action)
	assert.Equal(t, held.ID, audit.events[0].TargetID)
	assert.Equal(t, "o@example.com", audit.events[0].Actor)
	assert.Equal(t, AuditExecuteSwept, audit.events[1].Action)
	assert.Equal(t, someID, audit.events[1].TargetID)
	assert.Equal(t, AuditActorSystem, audit.events[1].Actor)
	assert.Contains(t, audit.events[1].Details, StatusOutcomeUnknown)
}
