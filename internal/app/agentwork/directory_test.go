package agentwork

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentidentity"
	"github.com/vulngraph/vulngraph/internal/app/apikey"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/mcpauth"
)

type fakeConnectors struct {
	byID     map[string]connector.Connector
	orgs     map[string][]connector.OrgAccount
	gets     []string
	orgReads []string
}

func (f *fakeConnectors) Get(_ context.Context, id string) (connector.Connector, error) {
	f.gets = append(f.gets, id)
	c, ok := f.byID[id]
	if !ok {
		return connector.Connector{}, errors.New("not found")
	}
	return c, nil
}

func (f *fakeConnectors) OrgAccounts(_ context.Context, orgID string) ([]connector.OrgAccount, error) {
	f.orgReads = append(f.orgReads, orgID)
	return f.orgs[orgID], nil
}

type fakeFindings struct {
	rows  []finding.Finding
	calls int
}

func (f *fakeFindings) ByIDs(context.Context, []string) ([]finding.Finding, error) {
	f.calls++
	return f.rows, nil
}

type fakeKeys struct {
	byOwner map[string][]apikey.APIKey
	lists   []string
}

func (f *fakeKeys) List(_ context.Context, userID string) ([]apikey.APIKey, error) {
	f.lists = append(f.lists, userID)
	return f.byOwner[userID], nil
}

type fakeIdentities struct{ rows []agentidentity.Identity }

func (f fakeIdentities) List(context.Context) ([]agentidentity.Identity, error) { return f.rows, nil }

type fakeGrants struct {
	rows []mcpauth.Grant
	all  bool
}

func (f *fakeGrants) ListGrants(_ context.Context, all bool) ([]mcpauth.Grant, error) {
	f.all = all
	return f.rows, nil
}

func TestSources_ConnectorsAreReadOncePerIDAndLabelledByAccount(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/exec"
	conns := &fakeConnectors{
		byID: map[string]connector.Connector{
			"c1": {ID: "c1", Name: "prod-aws", Type: connector.TypeAWS, Config: map[string]string{executor.ConfigExecuteRoleARN: role}},
			"c2": {ID: "c2", Name: "org-child", Type: connector.TypeAWS, Config: map[string]string{executor.ConfigExecuteRoleARN: role, connector.ChildKeyOrgConnectorID: "org1"}},
			"c3": {ID: "c3", Name: "org-child-2", Type: connector.TypeAWS, Config: map[string]string{connector.ChildKeyOrgConnectorID: "org1"}},
		},
		orgs: map[string][]connector.OrgAccount{"org1": {{ChildConnectorID: "c2", Name: "payments"}}},
	}
	got, err := Sources{ConnectorSvc: conns}.Connectors(context.Background(), []string{"c1", "c2", "c3", "missing"})
	require.Error(t, err, "the missing connector is reported")
	assert.Equal(t, map[string]ConnectorInfo{
		"c1": {Name: "prod-aws", AccountID: "123456789012", AccountLabel: "123456789012"},
		"c2": {Name: "org-child", AccountID: "123456789012", AccountLabel: "payments"},
		"c3": {Name: "org-child-2"},
	}, got)
	assert.Equal(t, []string{"org1"}, conns.orgReads, "one org read for both children")
}

func TestSources_FindingsInOneRead(t *testing.T) {
	f := &fakeFindings{rows: []finding.Finding{{ID: "f1", Title: "Public S3 bucket", Severity: "critical"}, {ID: "f2"}}}
	got, err := Sources{FindingSvc: f}.Findings(context.Background(), []string{"f1", "f2"})
	require.NoError(t, err)
	assert.Equal(t, map[string]FindingInfo{"f1": {Title: "Public S3 bucket", Severity: "critical"}}, got, "an untitled finding is not a name")
	assert.Equal(t, 1, f.calls)

	_, err = Sources{FindingSvc: f}.Findings(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, 1, f.calls, "no ids, no read")
}

func TestSources_AgentNamesByCredentialKind(t *testing.T) {
	keys := &fakeKeys{byOwner: map[string][]apikey.APIKey{
		"u1": {{ID: "k1", Name: "triage-bot"}, {ID: "k2", Name: "other"}},
		"u2": {{ID: "k3", Name: ""}},
	}}
	grants := &fakeGrants{rows: []mcpauth.Grant{{ID: "g1", ClientName: "Claude Desktop"}}}
	d := Sources{KeySvc: keys, IdentitySvc: fakeIdentities{rows: []agentidentity.Identity{{ID: "i1", Name: "ci-agent"}}}, GrantSvc: grants}
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-admin", Role: auth.RoleAdmin})
	got, err := d.AgentNames(ctx, []AgentRef{
		{Ref: "key:k1", OwnerID: "u1"}, {Ref: "key:k2", OwnerID: "u1"}, {Ref: "key:k3", OwnerID: "u2"},
		{Ref: "identity:i1", OwnerID: "u1"}, {Ref: "oauth:g1", OwnerID: "u1"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"key:k1": "triage-bot", "key:k2": "other", "identity:i1": "ci-agent", "oauth:g1": "Claude Desktop",
	}, got, "a key with no name is left to the owner fallback")
	assert.ElementsMatch(t, []string{"u1", "u2"}, keys.lists, "one key read per owner")
	assert.True(t, grants.all, "an admin sees every grant")
}

// A key or identity name is not for every viewer: only an admin reads
// others', and anyone reads their own keys.
func TestSources_NonAdminSeesOnlyTheirOwnKeyNames(t *testing.T) {
	keys := &fakeKeys{byOwner: map[string][]apikey.APIKey{
		"u-v":   {{ID: "mine", Name: "my-key"}},
		"u-oth": {{ID: "theirs", Name: "secret-name"}},
	}}
	d := Sources{KeySvc: keys, IdentitySvc: fakeIdentities{rows: []agentidentity.Identity{{ID: "i1", Name: "ci-agent"}}}}
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-v", Role: auth.RoleViewer})
	got, err := d.AgentNames(ctx, []AgentRef{
		{Ref: "key:mine", OwnerID: "u-v"}, {Ref: "key:theirs", OwnerID: "u-oth"}, {Ref: "identity:i1", OwnerID: "u-oth"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"key:mine": "my-key"}, got)
	assert.Equal(t, []string{"u-v"}, keys.lists, "another owner's keys are not even read")
}

func TestSources_NonAdminReadsOnlyOwnGrants(t *testing.T) {
	grants := &fakeGrants{}
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-v", Role: auth.RoleViewer})
	_, err := Sources{GrantSvc: grants}.AgentNames(ctx, []AgentRef{{Ref: "oauth:g1"}})
	require.NoError(t, err)
	assert.False(t, grants.all)
}
