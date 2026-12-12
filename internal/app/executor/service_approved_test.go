package executor

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type fakePrincipals struct{ users map[string]auth.User }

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
	svc := NewService(&fakeConnectors{c: c}).WithApprovals(testApprover(t)).WithPrincipals(fakePrincipals{users: users})
	req := ExecutionRequest{ConnectorID: "conn-1", Action: ActionEC2Stop, Params: map[string]string{ParamInstanceID: "i-abc", ParamRegion: "eu-west-1"}}
	preview, err := svc.DescribePlan(context.Background(), "conn-1", req.Action, req.Params)
	require.NoError(t, err)
	a := StoredApproval{ApproverID: "u-approverAlice", AuthorityVersion: 3, PlanHash: preview.PlanHash, ApprovedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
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
	for name, c := range map[string]struct {
		users  map[string]auth.User
		change func(*ExecutionRequest, *StoredApproval)
	}{
		"expired":           {map[string]auth.User{"u-approverAlice": approverAlice}, func(_ *ExecutionRequest, a *StoredApproval) { a.ExpiresAt = time.Now().Add(-time.Second) }},
		"other plan":        {map[string]auth.User{"u-approverAlice": approverAlice}, func(r *ExecutionRequest, _ *StoredApproval) { r.Params[ParamInstanceID] = "i-def" }},
		"approver gone":     {map[string]auth.User{}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver disabled": {map[string]auth.User{"u-approverAlice": disabled}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver demoted":  {map[string]auth.User{"u-approverAlice": demoted}, func(*ExecutionRequest, *StoredApproval) {}},
		"authority changed": {map[string]auth.User{"u-approverAlice": bumped}, func(*ExecutionRequest, *StoredApproval) {}},
		"approver too new":  {map[string]auth.User{"u-approverAlice": young}, func(*ExecutionRequest, *StoredApproval) {}},
		"no approver named": {map[string]auth.User{"u-approverAlice": approverAlice}, func(_ *ExecutionRequest, a *StoredApproval) { a.ApproverID = "" }},
		"token also given":  {map[string]auth.User{"u-approverAlice": approverAlice}, func(r *ExecutionRequest, _ *StoredApproval) { r.ApprovalToken = "x.y" }},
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
