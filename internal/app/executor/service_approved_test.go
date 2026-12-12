package executor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type fakePrincipals struct{ users map[string]auth.User }

// fakeRunHistory answers ResourceRunSince from the resources it holds,
// recording what it was asked. startedMeanwhile reports a run only to the
// check made after this run's intent row (exceptRunID set), as when another
// run starts between the first check and the cloud call.
type fakeRunHistory struct {
	touched          map[string]bool
	startedMeanwhile bool
	err              error
	asked            []string
	since            []time.Time
}

func (f *fakeRunHistory) ResourceRunSince(_ context.Context, resource string, since time.Time, exceptRunID string) (bool, error) {
	f.asked = append(f.asked, resource+" except="+map[bool]string{true: "own", false: "none"}[exceptRunID != ""])
	f.since = append(f.since, since)
	return f.touched[resource] || (f.startedMeanwhile && exceptRunID != ""), f.err
}

func (f fakePrincipals) GetUserByID(_ context.Context, id string) (auth.User, error) {
	u, ok := f.users[id]
	if !ok {
		return auth.User{}, auth.ErrNotFound
	}
	return u, nil
}

var (
	longAgo       = time.Now().Add(-365 * 24 * time.Hour)
	approverAlice = auth.User{ID: "u-approverAlice", Email: "alice@example.com", Role: auth.RoleAdmin, CreatedAt: longAgo, AdminSince: longAgo, AuthorityVersion: 3}
)

// approvedSetup is an executor whose connector stops i-abc, with approverAlice's
// stored approval of that plan, and the agent key of bob that carries it out.
func approvedSetup(t *testing.T, c connector.Connector, users map[string]auth.User) (*Service, ExecutionRequest, StoredApproval, context.Context) {
	t.Helper()
	svc := NewService(&fakeConnectors{c: c}).WithApprovals(testApprover(t)).WithPrincipals(fakePrincipals{users: users}).WithRunHistory(&fakeRunHistory{})
	req := ExecutionRequest{ConnectorID: "conn-1", Action: ActionEC2Stop, Params: map[string]string{ParamInstanceID: "i-abc", ParamRegion: "eu-west-1"}}
	preview, err := svc.DescribePlan(context.Background(), "conn-1", req.Action, req.Params)
	require.NoError(t, err)
	a := StoredApproval{ApproverID: "u-approverAlice", AuthorityVersion: 3, PlanHash: preview.PlanHash,
		PlannedAt: time.Now().Add(-time.Minute), ApprovedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	agent := auth.ContextWithAPIKey(adminCtx("bob@example.com"), auth.APIKeyRecord{ID: "key-bob", UserID: "uid:bob@example.com"})
	return svc, req, a, agent
}

func executable() connector.Connector {
	return rwConnector(connector.TypeAWS, map[string]string{"region": "eu-west-1", ConfigExecuteRoleARN: "arn:aws:iam::1:role/Exec"})
}

// A current approval gets past every approval check and reaches the cloud
// call; the grant it mints is spent, so the same approval cannot run twice.
func TestExecuteApproved_RunsOnceOnACurrentApproval(t *testing.T) {
	svc, req, a, agent := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	var calls int
	svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
		calls++
		return ExecutionResult{Detail: "stopped"}, nil
	}
	res, err := svc.ExecuteApproved(agent, req, a)
	require.NoError(t, err)
	require.Equal(t, "stopped", res.Detail)
	require.Equal(t, 1, calls)
}

// Every way an approval can stop counting is refused before the cloud call.
func TestExecuteApproved_RefusesAnApprovalThatNoLongerCounts(t *testing.T) {
	disabled := approverAlice
	now := time.Now()
	disabled.DisabledAt = &now
	demoted := approverAlice
	demoted.Role = auth.RoleAnalyst
	bumped := approverAlice
	bumped.AuthorityVersion = 4
	young := approverAlice
	young.AdminSince = time.Now()
	// An admin for 24h30m now, but for only 23h45m when they approved, 45
	// minutes ago (inside the destructive cap, so only the age check refuses).
	youngThen := approverAlice
	youngThen.AdminSince = time.Now().Add(-24*time.Hour - 30*time.Minute)
	approvedYoung := func(_ *ExecutionRequest, a *StoredApproval) {
		a.PlannedAt, a.ApprovedAt = time.Now().Add(-time.Hour), time.Now().Add(-45*time.Minute)
	}
	for name, c := range map[string]struct {
		users  map[string]auth.User
		change func(*ExecutionRequest, *StoredApproval)
	}{
		"expired":                         {map[string]auth.User{"u-approverAlice": approverAlice}, func(_ *ExecutionRequest, a *StoredApproval) { a.ExpiresAt = time.Now().Add(-time.Second) }},
		"other plan":                      {map[string]auth.User{"u-approverAlice": approverAlice}, func(r *ExecutionRequest, _ *StoredApproval) { r.Params[ParamInstanceID] = "i-def" }},
		"approver gone":                   {map[string]auth.User{}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver disabled":               {map[string]auth.User{"u-approverAlice": disabled}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver demoted":                {map[string]auth.User{"u-approverAlice": demoted}, func(*ExecutionRequest, *StoredApproval) {}},
		"authority changed":               {map[string]auth.User{"u-approverAlice": bumped}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver too new":                {map[string]auth.User{"u-approverAlice": young}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver too new when approving": {map[string]auth.User{"u-approverAlice": youngThen}, approvedYoung},
		"no approval time":                {map[string]auth.User{"u-approverAlice": approverAlice}, func(_ *ExecutionRequest, a *StoredApproval) { a.ApprovedAt = time.Time{} }},
		"no proposal time":                {map[string]auth.User{"u-approverAlice": approverAlice}, func(_ *ExecutionRequest, a *StoredApproval) { a.PlannedAt = time.Time{} }},
		"no approver named":               {map[string]auth.User{"u-approverAlice": approverAlice}, func(_ *ExecutionRequest, a *StoredApproval) { a.ApproverID = "" }},
		"token also given":                {map[string]auth.User{"u-approverAlice": approverAlice}, func(r *ExecutionRequest, _ *StoredApproval) { r.ApprovalToken = "x.y" }},
	} {
		t.Run(name, func(t *testing.T) {
			svc, req, a, agent := approvedSetup(t, executable(), c.users)
			svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
				t.Fatal("the cloud call must not run")
				return ExecutionResult{}, nil
			}
			c.change(&req, &a)
			_, err := svc.ExecuteApproved(agent, req, a)
			require.ErrorIs(t, err, ErrApprovalInvalid)
		})
	}
}

// The person who approved cannot carry their own approval out with their own
// key: the minted grant names them, and Execute refuses an executor who is the
// approver.
func TestExecuteApproved_ApproverCannotRunTheirOwnApproval(t *testing.T) {
	svc, req, a, _ := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
		t.Fatal("the cloud call must not run")
		return ExecutionResult{}, nil
	}
	own := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), approverAlice), auth.APIKeyRecord{ID: "key-approverAlice", UserID: "u-approverAlice"})
	_, err := svc.ExecuteApproved(own, req, a)
	require.ErrorIs(t, err, ErrApprovalInvalid)
}

// A background caller with no person on the context is refused, as Execute
// refuses one.
func TestExecuteApproved_RefusesWithoutAPrincipal(t *testing.T) {
	svc, req, a, _ := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	_, err := svc.ExecuteApproved(context.Background(), req, a)
	require.ErrorIs(t, err, ErrNoPrincipal)
}

// Without a user lookup no stored approval can be checked, so none runs.
func TestExecuteApproved_RefusesWhenUnwired(t *testing.T) {
	svc, req, a, agent := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	svc.principals = nil
	_, err := svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrApprovalRequired)

	svc, req, a, agent = approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	svc.runs = nil
	_, err = svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrApprovalRequired)
}

// A run on the approved change's resource after the approval voids it: an
// approved ec2_start must not undo an ec2_stop someone ran to contain the
// instance since. Not knowing refuses too.
func TestExecuteApproved_RefusesAfterAnotherRunOnTheResource(t *testing.T) {
	svc, req, a, agent := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	req.Action = ActionEC2Start
	preview, err := svc.DescribePlan(context.Background(), req.ConnectorID, req.Action, req.Params)
	require.NoError(t, err)
	a.PlanHash = preview.PlanHash
	runs := &fakeRunHistory{touched: map[string]bool{resourceKey(ActionEC2Stop, preview.Params): true}}
	svc.runs = runs
	svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
		t.Fatal("the cloud call must not run")
		return ExecutionResult{}, nil
	}
	_, err = svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Equal(t, []string{"aws-ec2-instance:eu-west-1/i-abc except=none"}, runs.asked, "any connector's runs count")
	require.Equal(t, []time.Time{a.PlannedAt}, runs.since, "a run between the proposal and the approval voids it too")

	svc.runs = &fakeRunHistory{err: errors.New("clickhouse down")}
	_, err = svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrAuditUnavailable)
}

// A run that starts on the resource after the first check is seen by the
// second one, made once this run's intent row is written and before the cloud
// call, which then does not happen.
func TestExecuteApproved_RefusesARunThatStartedMeanwhile(t *testing.T) {
	svc, req, a, agent := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	runs := &fakeRunHistory{startedMeanwhile: true}
	svc.runs = runs
	audit := &fakeAuditor{}
	svc.audit = audit
	svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
		t.Fatal("the cloud call must not run")
		return ExecutionResult{}, nil
	}
	_, err := svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.Equal(t, []string{"aws-ec2-instance:eu-west-1/i-abc except=none", "aws-ec2-instance:eu-west-1/i-abc except=own"}, runs.asked)
	var intent AuditEvent
	for _, e := range audit.events {
		if e.Action == AuditActionExecuteIntent {
			intent = e
		}
	}
	require.Contains(t, intent.Details, `"run_id":`, "the intent row carries the run id the second check leaves out")
	require.Contains(t, intent.Details, `"resource":"aws-ec2-instance:eu-west-1/i-abc"`)
}

// A destructive change's stored approval counts for at most an hour in the
// executor too, whatever expiry it was stored with (one from before the cap).
func TestExecuteApproved_RefusesALongLivedDestructiveApproval(t *testing.T) {
	svc, req, a, agent := approvedSetup(t, executable(), map[string]auth.User{"u-approverAlice": approverAlice})
	a.PlannedAt, a.ApprovedAt, a.ExpiresAt = time.Now().Add(-3*time.Hour), time.Now().Add(-2*time.Hour), time.Now().Add(22*time.Hour)
	svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
		t.Fatal("the cloud call must not run")
		return ExecutionResult{}, nil
	}
	_, err := svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.ErrorContains(t, err, "destructive")
}

// Every action names the resource it changes, and the two EC2 actions name
// the same one.
func TestResourceKeyCoversEveryAction(t *testing.T) {
	for action := range specs {
		require.Contains(t, resourceOf, action, "%s has no resource for stored approvals to check", action)
	}
	p := map[string]string{ParamRegion: "eu-west-1", ParamInstanceID: "i-abc"}
	require.Equal(t, resourceKey(ActionEC2Stop, p), resourceKey(ActionEC2Start, p))
	require.NotEqual(t, resourceKey(ActionS3BlockPublic, map[string]string{ParamBucketName: "x"}),
		resourceKey(ActionIAMKeyDisable, map[string]string{ParamUsername: "x"}))
}

// The plan a person approves names the account the change runs in, and the
// stored approval binds it: an execution role repointed at another account
// after the approval no longer matches.
func TestExecuteApproved_RefusesAConnectorRepointedAtAnotherAccount(t *testing.T) {
	conns := &fakeConnectors{c: rwConnector(connector.TypeAWS, map[string]string{"region": "eu-west-1", ConfigExecuteRoleARN: "arn:aws:iam::111111111111:role/Exec"})}
	svc := NewService(conns).WithApprovals(testApprover(t)).
		WithPrincipals(fakePrincipals{users: map[string]auth.User{"u-approverAlice": approverAlice}}).WithRunHistory(&fakeRunHistory{})
	req := ExecutionRequest{ConnectorID: "conn-1", Action: ActionEC2Stop, Params: map[string]string{ParamInstanceID: "i-abc"}}
	preview, err := svc.DescribePlan(context.Background(), "conn-1", req.Action, req.Params)
	require.NoError(t, err)
	require.Contains(t, preview.Plan, "AWS account 111111111111")
	a := StoredApproval{ApproverID: "u-approverAlice", AuthorityVersion: 3, PlanHash: preview.PlanHash,
		PlannedAt: time.Now(), ApprovedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	conns.c.Config[ConfigExecuteRoleARN] = "arn:aws:iam::222222222222:role/Exec"
	svc.call = func(context.Context, connector.Connector, Action, map[string]string) (ExecutionResult, error) {
		t.Fatal("the cloud call must not run")
		return ExecutionResult{}, nil
	}
	agent := auth.ContextWithAPIKey(adminCtx("bob@example.com"), auth.APIKeyRecord{ID: "key-bob", UserID: "uid:bob@example.com"})
	_, err = svc.ExecuteApproved(agent, req, a)
	require.ErrorIs(t, err, ErrApprovalInvalid)
	require.ErrorContains(t, err, "222222222222")
}

// CheckApprover refuses an admin too new to approve, as the executor would
// when the approval runs.
func TestCheckApprover(t *testing.T) {
	svc := NewService(&fakeConnectors{})
	require.NoError(t, svc.CheckApprover(approverAlice))
	young := approverAlice
	young.AdminSince = time.Now().Add(-time.Hour)
	require.ErrorIs(t, svc.CheckApprover(young), ErrApprovalInvalid)
	unknown := approverAlice
	unknown.CreatedAt, unknown.AdminSince = time.Time{}, time.Time{}
	require.ErrorIs(t, svc.CheckApprover(unknown), ErrApprovalInvalid)
}

// DescribePlan refuses what could never run: a read-only connector, one with
// no execution principal, or the wrong connector type.
func TestDescribePlan_RefusesWhatCannotRun(t *testing.T) {
	ro := executable()
	ro.Mode = connector.ModeReadOnly
	for name, c := range map[string]struct {
		conn connector.Connector
		want error
	}{
		"read only":    {ro, ErrCapabilityMissing},
		"no exec role": {rwConnector(connector.TypeAWS, map[string]string{"region": "eu-west-1"}), ErrNoExecutionRole},
		"wrong type":   {rwConnector(connector.TypeGCP, map[string]string{ConfigExecuteServiceAccount: "sa@p.iam"}), ErrCapabilityMissing},
	} {
		svc := NewService(&fakeConnectors{c: c.conn})
		_, err := svc.DescribePlan(context.Background(), "conn-1", ActionEC2Stop, map[string]string{ParamInstanceID: "i-abc"})
		require.ErrorIs(t, err, c.want, name)
	}
	p, err := NewService(&fakeConnectors{c: executable()}).DescribePlan(context.Background(), "conn-1", ActionEC2Stop, map[string]string{ParamInstanceID: "i-abc"})
	require.NoError(t, err)
	require.Equal(t, PlanFingerprint(p.Plan), p.PlanHash)
	require.Equal(t, "eu-west-1", p.Params[ParamRegion], "resolved params carry the connector's region")
}
