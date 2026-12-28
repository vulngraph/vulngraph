//go:build integration

package agentwork

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

var pgDSN = cmp.Or(os.Getenv("TEST_DATABASE_URL"), "postgres://graph:graph@localhost:5432/graph?sslmode=disable")

// Requires `docker compose up` (or TEST_DATABASE_URL) and applied migrations
// (graph migrate).
func itService(t *testing.T) (*Service, *stubPlanner, context.Context) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	planner := &stubPlanner{}
	connector := "it-" + uuid.NewString()
	planner.connector = connector
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM agent_work_items WHERE subject_id IN (SELECT id::text FROM agent_proposals WHERE connector_id = $1)", connector)
		_, _ = pool.Exec(ctx, "DELETE FROM agent_proposals WHERE connector_id = $1", connector)
	})
	return NewService(NewPGRepo(pool), planner), planner, ctx
}

// The whole loop on Postgres: an agent proposes, another agent gives a second
// opinion, a person asks for changes, the agent revises, a person approves,
// the decision reaches the agent's queue, and the approved fix runs once.
func TestAgentWork_ProposalLifecycle(t *testing.T) {
	svc, planner, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-owner", "key-it-1", auth.RoleAdmin)
	reviewer := agentCtx(ctx, "u-it-reviewer", "key-it-2", auth.RoleAnalyst)
	human := personCtx(ctx, "u-it-human", auth.RoleAdmin)

	p, err := svc.Propose(agent, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop",
		Params: map[string]string{"instance_id": "i-1"}, Rationale: "exposed and unpatched"})
	require.NoError(t, err)
	require.Equal(t, StatusPending, p.Status)
	require.Equal(t, 1, p.Revision)
	require.Equal(t, "key:key-it-1", p.Agent)

	_, err = svc.RequestReview(agent, p.ID, "is stopping it safe?", "")
	require.NoError(t, err)
	own, _, err := svc.Queue(agent, []string{KindReview}, 0)
	require.NoError(t, err)
	require.NotContains(t, workIDsFor(own, p.ID), p.ID, "the proposer does not see its own review request")
	queue, _, err := svc.Queue(reviewer, []string{KindReview}, 0)
	require.NoError(t, err)
	review := findFor(t, queue, p.ID)
	_, err = svc.Claim(reviewer, review.ID)
	require.NoError(t, err)
	rv, err := svc.SubmitReview(reviewer, review.ID, VerdictNeedsChanges, "drain it from the load balancer first")
	require.NoError(t, err)
	require.Equal(t, "key:key-it-2", rv.Agent)

	got, err := svc.Get(human, p.ID)
	require.NoError(t, err)
	require.Len(t, got.Reviews, 1)

	_, err = svc.Decide(human, p.ID, StatusChangesRequested, "follow the reviewer")
	require.NoError(t, err)
	decided, _, err := svc.Queue(agent, []string{KindProposalDecided}, 0)
	require.NoError(t, err)
	require.Contains(t, findFor(t, decided, p.ID).Instructions, "follow the reviewer")

	planner.plan = "stop i-2 instead"
	v2, err := svc.Revise(agent, p.ID, NewProposal{Params: map[string]string{"instance_id": "i-2"}, Rationale: "the other replica"})
	require.NoError(t, err)
	require.Equal(t, 2, v2.Revision)
	require.Equal(t, p.RootID, v2.RootID)
	old, err := svc.Get(human, p.ID)
	require.NoError(t, err)
	require.Equal(t, StatusSuperseded, old.Status)

	_, err = svc.Decide(human, v2.ID, StatusApproved, "")
	require.NoError(t, err)

	var runs atomic.Int32
	run := func(_ context.Context, got Proposal, a executor.StoredApproval) (executor.ExecutionResult, error) {
		runs.Add(1)
		require.Equal(t, uuidFor("u-it-human"), a.ApproverID)
		require.Equal(t, got.PlanHash, a.PlanHash)
		return executor.ExecutionResult{Detail: "stopped i-2"}, nil
	}
	// Two concurrent calls: one runs, the other is refused.
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { _, _, errs[i] = svc.Execute(agent, v2.ID, run) })
	}
	wg.Wait()
	require.Equal(t, int32(1), runs.Load(), "an approval runs once")
	require.True(t, (errs[0] == nil) != (errs[1] == nil))
	for _, e := range errs {
		if e != nil {
			require.ErrorIs(t, e, ErrWrongState)
		}
	}
	done, err := svc.Get(human, v2.ID)
	require.NoError(t, err)
	require.Equal(t, StatusExecuted, done.Status)
	require.Equal(t, "stopped i-2", done.ExecutionDetail)
}

// A person cannot decide a proposal their own credential made, an agent
// cannot run another agent's proposal, and a proposal past its approval does
// not run.
func TestAgentWork_ApprovalBoundaries(t *testing.T) {
	svc, planner, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-owner", "key-it-1", auth.RoleAdmin)
	other := agentCtx(ctx, "u-it-other", "key-it-3", auth.RoleAdmin)
	owner := personCtx(ctx, "u-it-owner", auth.RoleAdmin)
	human := personCtx(ctx, "u-it-human", auth.RoleAdmin)
	p, err := svc.Propose(agent, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop",
		Params: map[string]string{"instance_id": "i-1"}, Rationale: "r"})
	require.NoError(t, err)

	_, err = svc.Decide(owner, p.ID, StatusApproved, "")
	require.ErrorIs(t, err, ErrOwnProposal)
	_, err = svc.Decide(agent, p.ID, StatusApproved, "")
	require.ErrorIs(t, err, ErrNeedsPerson)

	planner.plan = "something else now"
	_, err = svc.Decide(human, p.ID, StatusApproved, "")
	require.ErrorIs(t, err, ErrWrongState, "a plan that changed since it was proposed is not approved")
	planner.plan = ""

	svc.WithApprovalTTL(time.Millisecond)
	_, err = svc.Decide(human, p.ID, StatusApproved, "")
	require.NoError(t, err)
	_, _, err = svc.Execute(other, p.ID, nil)
	require.ErrorIs(t, err, ErrNotYours)
	time.Sleep(5 * time.Millisecond)
	_, _, err = svc.Execute(agent, p.ID, nil)
	require.ErrorIs(t, err, ErrWrongState, "an expired approval does not run")
	got, err := svc.Get(human, p.ID)
	require.NoError(t, err)
	require.Equal(t, StatusExpired, got.EffectiveStatus(time.Now()))
}

// The open-proposal cap holds under concurrent submissions.
func TestAgentWork_OpenProposalCapHoldsConcurrently(t *testing.T) {
	svc, planner, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-owner", "key-cap-"+uuid.NewString(), auth.RoleAdmin)
	var wg sync.WaitGroup
	var ok, refused atomic.Int32
	for range MaxOpenProposalsPerAgent + 10 {
		wg.Go(func() {
			_, err := svc.Propose(agent, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop",
				Params: map[string]string{"instance_id": "i-1"}, Rationale: "r"})
			switch {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, ErrTooMany):
				refused.Add(1)
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	require.Equal(t, int32(MaxOpenProposalsPerAgent), ok.Load())
	require.Equal(t, int32(10), refused.Load())
}

// An item one agent holds cannot be taken or completed by another until its
// lease runs out, and an investigation addressed to one agent is not offered
// to others.
func TestAgentWork_ClaimsAndAddressing(t *testing.T) {
	svc, _, ctx := itService(t)
	human := personCtx(ctx, "u-it-human", auth.RoleAnalyst)
	a := agentCtx(ctx, "u-it-a", "key-a-"+uuid.NewString(), auth.RoleAnalyst)
	b := agentCtx(ctx, "u-it-b", "key-b-"+uuid.NewString(), auth.RoleAnalyst)
	aRef := "key:" + mustKey(a)

	addressed, err := svc.CreateWork(human, NewWorkItem{SubjectKind: SubjectFinding, SubjectID: "f-" + uuid.NewString(), Title: "look", Assignee: aRef})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = svc.repo.Cancel(context.Background(), addressed.ID, time.Now()) })
	bq, _, err := svc.Queue(b, nil, 0)
	require.NoError(t, err)
	require.NotContains(t, workIDs(bq), addressed.ID)
	_, err = svc.Claim(b, addressed.ID)
	require.ErrorIs(t, err, ErrWrongState)

	_, err = svc.Claim(a, addressed.ID)
	require.NoError(t, err)
	_, err = svc.Complete(b, addressed.ID, "done")
	require.ErrorIs(t, err, ErrWrongState)
	w, err := svc.Complete(a, addressed.ID, "the bucket is public on purpose")
	require.NoError(t, err)
	require.Equal(t, WorkDone, w.Status)
}

// An agent limited to some accounts is offered and may claim only the work
// a person addressed to it, never the open pool, which can name anything in
// the estate.
func TestAgentWork_AccountLimitedAgentSeesOnlyItsOwnWork(t *testing.T) {
	svc, planner, ctx := itService(t)
	human := personCtx(ctx, "u-it-human", auth.RoleAnalyst)
	s111, _ := estatescope.New([]string{"111"})
	limited := estatescope.With(agentCtx(ctx, "u-it-l", "key-l-"+uuid.NewString(), auth.RoleAnalyst), s111)
	ref := "key:" + mustKey(limited)

	open, err := svc.CreateWork(human, NewWorkItem{SubjectKind: SubjectFinding, SubjectID: "f-" + uuid.NewString(), Title: "anyone"})
	require.NoError(t, err)
	mine, err := svc.CreateWork(human, NewWorkItem{SubjectKind: SubjectFinding, SubjectID: "f-" + uuid.NewString(), Title: "you", Assignee: ref})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = svc.repo.Cancel(context.Background(), open.ID, time.Now())
		_, _ = svc.repo.Cancel(context.Background(), mine.ID, time.Now())
	})

	q, _, err := svc.Queue(limited, nil, 0)
	require.NoError(t, err)
	require.Contains(t, workIDs(q), mine.ID)
	require.NotContains(t, workIDs(q), open.ID)
	_, err = svc.Claim(limited, open.ID)
	require.ErrorIs(t, err, ErrWrongState)
	_, err = svc.Claim(limited, mine.ID)
	require.NoError(t, err)

	unlimited := agentCtx(ctx, "u-it-l", "key-u-"+uuid.NewString(), auth.RoleAnalyst)
	q, _, err = svc.Queue(unlimited, nil, 0)
	require.NoError(t, err)
	require.Contains(t, workIDs(q), open.ID, "an unlimited agent still sees the open pool")

	// Another agent's review request, addressed to the limited agent, could
	// name a change in any account: it is neither offered nor claimable.
	proposer := agentCtx(ctx, "u-it-p", "key-p-"+uuid.NewString(), auth.RoleAdmin)
	p, err := svc.Propose(proposer, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop", Params: map[string]string{"instance_id": "i-" + uuid.NewString()}, Rationale: "r"})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = svc.repo.Withdraw(context.Background(), p.ID, time.Now()) })
	review, err := svc.RequestReview(proposer, p.ID, "check this", ref)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = svc.repo.Cancel(context.Background(), review.ID, time.Now()) })
	q, _, err = svc.Queue(limited, nil, 0)
	require.NoError(t, err)
	require.NotContains(t, workIDs(q), review.ID)
	// Out of scope reads as absent, so the refusal names nothing about the change.
	_, err = svc.Claim(limited, review.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

type stubPlanner struct {
	connector string
	plan      string
}

func (s *stubPlanner) DescribePlan(_ context.Context, connectorID string, action executor.Action, params map[string]string) (executor.PlanPreview, error) {
	if connectorID != s.connector {
		return executor.PlanPreview{}, executor.ErrCapabilityMissing
	}
	plan := s.plan
	if plan == "" {
		plan = string(action) + " " + params["instance_id"]
	}
	return executor.PlanPreview{Plan: plan, PlanHash: executor.PlanFingerprint(plan), Params: params}, nil
}

func (s *stubPlanner) CheckApprover(auth.User) error { return nil }

func agentCtx(ctx context.Context, userID, keyID string, role auth.Role) context.Context {
	ctx = auth.ContextWithUser(ctx, auth.User{ID: uuidFor(userID), Email: userID + "@example.com", Role: role, AuthorityVersion: 1})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: keyID, UserID: uuidFor(userID), Scope: "admin"})
}

func personCtx(ctx context.Context, userID string, role auth.Role) context.Context {
	return auth.ContextWithUser(ctx, auth.User{ID: uuidFor(userID), Email: userID + "@example.com", Role: role, AuthorityVersion: 1})
}

// uuidFor maps a readable test user name to a stable uuid (the columns are
// uuid-typed).
func uuidFor(name string) string { return uuid.NewSHA1(uuid.NameSpaceOID, []byte(name)).String() }

func mustKey(ctx context.Context) string {
	k, _ := auth.APIKeyFromContext(ctx)
	return k.ID
}

func workIDs(items []WorkItem) []string {
	out := make([]string, len(items))
	for i, w := range items {
		out[i] = w.ID
	}
	return out
}

func workIDsFor(items []WorkItem, subject string) []string {
	var out []string
	for _, w := range items {
		if w.SubjectID == subject {
			out = append(out, w.SubjectID)
		}
	}
	return out
}

func findFor(t *testing.T, items []WorkItem, subject string) WorkItem {
	t.Helper()
	for _, w := range items {
		if w.SubjectID == subject {
			return w
		}
	}
	t.Fatalf("no work item for %s in %d items", subject, len(items))
	return WorkItem{}
}

// A proposal holds at most MaxOpenReviewRequests open review requests, so one
// agent cannot fill the queue; and one claim yields one review, however many
// times the reviewer submits at once.
func TestAgentWork_ReviewRequestCapAndOneReviewPerClaim(t *testing.T) {
	svc, planner, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-cap", "key-cap-"+uuid.NewString(), auth.RoleAdmin)
	reviewer := agentCtx(ctx, "u-it-rev", "key-rev-"+uuid.NewString(), auth.RoleAnalyst)
	p, err := svc.Propose(agent, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop",
		Params: map[string]string{"instance_id": "i-" + uuid.NewString()}, Rationale: "r"})
	require.NoError(t, err)
	var first WorkItem
	for i := range MaxOpenReviewRequests {
		w, err := svc.RequestReview(agent, p.ID, "check", "")
		require.NoError(t, err)
		if i == 0 {
			first = w
		}
	}
	_, err = svc.RequestReview(agent, p.ID, "check", "")
	require.ErrorIs(t, err, ErrTooMany)

	_, err = svc.Claim(reviewer, first.ID)
	require.NoError(t, err)
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.SubmitReview(reviewer, first.ID, VerdictAgree, "fine"); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, int32(1), ok.Load())
	got, err := svc.Get(personCtx(ctx, "u-it-h", auth.RoleAdmin), p.ID)
	require.NoError(t, err)
	require.Len(t, got.Reviews, 1, "one claim, one review")
}

// A run that never recorded its result reads as outcome_unknown once it is
// older than StaleExecutionAfter.
func TestAgentWork_StaleExecutionSweep(t *testing.T) {
	svc, planner, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-stale", "key-stale-"+uuid.NewString(), auth.RoleAdmin)
	human := personCtx(ctx, "u-it-stale-h", auth.RoleAdmin)
	p, err := svc.Propose(agent, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop",
		Params: map[string]string{"instance_id": "i-" + uuid.NewString()}, Rationale: "r"})
	require.NoError(t, err)
	_, err = svc.Decide(human, p.ID, StatusApproved, "")
	require.NoError(t, err)
	_, err = svc.repo.StartExecution(ctx, p.ID, time.Now())
	require.NoError(t, err)

	require.NoError(t, svc.SweepStaleExecutions(ctx))
	got, err := svc.Get(human, p.ID)
	require.NoError(t, err)
	require.Equal(t, StatusExecuting, got.Status, "a run in flight is left alone")

	svc.now = func() time.Time { return time.Now().Add(2 * StaleExecutionAfter) }
	require.NoError(t, svc.SweepStaleExecutions(ctx))
	got, err = svc.Get(human, p.ID)
	require.NoError(t, err)
	require.Equal(t, StatusOutcomeUnknown, got.Status)
}

// A code_fix proposal on Postgres: approved by a person, never started by
// StartExecution (the SQL refuses the kind as well as the service).
func TestAgentWork_CodeFixNeverStartsExecution(t *testing.T) {
	svc, _, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-owner", "key-it-cf", auth.RoleAdmin)
	human := personCtx(ctx, "u-it-human", auth.RoleAdmin)
	finding := "it-cf-" + uuid.NewString()
	t.Cleanup(func() {
		pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
		if err == nil {
			defer pool.Close()
			_, _ = pool.Exec(ctx, "DELETE FROM agent_work_items WHERE subject_id IN (SELECT id::text FROM agent_proposals WHERE finding_id = $1)", finding)
			_, _ = pool.Exec(ctx, "DELETE FROM agent_proposals WHERE finding_id = $1", finding)
		}
	})

	p, err := svc.ProposeCodeFix(agent, NewCodeFix{FindingID: finding, Repo: "acme-corp/infra", Path: "main.tf", Summary: "close 22", Rationale: "r"})
	require.NoError(t, err)
	require.Equal(t, ProposalCodeFix, p.Kind)

	approved, err := svc.Decide(human, p.ID, StatusApproved, "")
	require.NoError(t, err)
	require.Equal(t, StatusApproved, approved.Status)
	require.Equal(t, ProposalCodeFix, approved.Kind)

	_, err = NewPGRepo(svcPool(t, ctx)).StartExecution(ctx, p.ID, time.Now())
	require.ErrorIs(t, err, ErrWrongState, "the SQL refuses a code_fix kind")
	_, _, err = svc.Execute(agent, p.ID, func(context.Context, Proposal, executor.StoredApproval) (executor.ExecutionResult, error) {
		t.Fatal("must not run")
		return executor.ExecutionResult{}, nil
	})
	require.ErrorIs(t, err, ErrWrongState)
}

// The list carries each proposal's reviews (it used to send [] for every
// one) and pages: truncated with a cursor while more exist, and the cursor
// reads the rest with nothing repeated.
func TestAgentWork_ListCarriesReviewsAndPages(t *testing.T) {
	svc, planner, ctx := itService(t)
	agent := agentCtx(ctx, "u-it-owner", "key-it-list-"+uuid.NewString(), auth.RoleAdmin)
	reviewer := agentCtx(ctx, "u-it-reviewer", "key-it-list-rv", auth.RoleAnalyst)
	var ids []string
	for i := range 3 {
		p, err := svc.Propose(agent, NewProposal{ConnectorID: planner.connector, Action: "ec2_stop",
			Params: map[string]string{"instance_id": fmt.Sprintf("i-%d", i)}, Rationale: "exposed"})
		require.NoError(t, err)
		ids = append(ids, p.ID)
	}
	_, err := svc.RequestReview(agent, ids[0], "safe?", "")
	require.NoError(t, err)
	queue, _, err := svc.Queue(reviewer, []string{KindReview}, 0)
	require.NoError(t, err)
	item := findFor(t, queue, ids[0])
	_, err = svc.Claim(reviewer, item.ID)
	require.NoError(t, err)
	_, err = svc.SubmitReview(reviewer, item.ID, VerdictAgree, "looks right")
	require.NoError(t, err)

	first, err := svc.List(agent, ProposalFilter{Limit: 2}, true)
	require.NoError(t, err)
	require.Len(t, first.Items, 2)
	require.True(t, first.Truncated)
	after, err := DecodeCursor(first.NextCursor)
	require.NoError(t, err)
	require.NotNil(t, after)
	rest, err := svc.List(agent, ProposalFilter{Limit: 2, After: after}, true)
	require.NoError(t, err)
	require.Len(t, rest.Items, 1)
	require.False(t, rest.Truncated)
	require.Empty(t, rest.NextCursor)

	seen := map[string]Proposal{}
	for _, p := range append(first.Items, rest.Items...) {
		require.NotContains(t, seen, p.ID, "a cursor page repeats nothing")
		seen[p.ID] = p
	}
	require.Len(t, seen, 3)
	require.Len(t, seen[ids[0]].Reviews, 1, "the list carries the reviews GET /api/agent/proposals/{id} does")
	require.Equal(t, "looks right", seen[ids[0]].Reviews[0].Notes)
	require.Empty(t, seen[ids[1]].Reviews)

	human := personCtx(ctx, "u-it-human", auth.RoleViewer)
	work, err := svc.ListWork(human, []string{WorkDone}, nil, 1)
	require.NoError(t, err)
	require.Len(t, work.Items, 1)
	require.True(t, work.Truncated == (work.NextCursor != ""))
	if work.Truncated {
		after, err := DecodeCursor(work.NextCursor)
		require.NoError(t, err)
		next, err := svc.ListWork(human, []string{WorkDone}, after, 1)
		require.NoError(t, err)
		require.NotEqual(t, work.Items[0].ID, next.Items[0].ID)
	}
}

func svcPool(t *testing.T, ctx context.Context) *pgxpool.Pool {
	t.Helper()
	pool, err := db.NewPool(ctx, pgDSN, db.MaxConnsWorker)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}
