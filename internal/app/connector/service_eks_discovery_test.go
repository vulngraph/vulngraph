package connector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func cluster(name string) DiscoveredEKSCluster {
	return DiscoveredEKSCluster{ARN: "arn:aws:eks:eu-west-1:111111111111:cluster/" + name, Name: name, Region: "eu-west-1"}
}

func TestEKSDiscoveryReconcilesAndKeepsSecretsOnParent(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := t.Context()
	parent, err := svc.Create(ctx, TypeAWS, "account", map[string]string{
		"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/reader", "external_id": "secret-id",
		"aws_access_key_id": "key", "aws_secret_access_key": "secret", "aws_session_token": "token", ConfigKeyDiscoverEKS: "true", ConfigKeyEKSEndpointAllowCIDRs: "10.0.0.0/8",
	}, "")
	require.NoError(t, err)
	manual, err := svc.Create(ctx, TypeKubernetes, "manual", map[string]string{"cluster_name": "covered"}, "")
	require.NoError(t, err)
	result, err := svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{cluster("covered"), cluster("new")}, true)
	require.NoError(t, err)
	require.Equal(t, 1, result.AlreadyCovered)
	require.Len(t, result.CreatedIDs, 1)
	id := result.CreatedIDs[0]
	stored, err := svc.getStored(ctx, id)
	require.NoError(t, err)
	require.Equal(t, map[string]string{KubernetesKeyMode: "eks", "region": "eu-west-1", "cluster_name": "new", "cluster_arn": cluster("new").ARN, ChildKeyAWSConnectorID: parent.ID}, stored.Config)
	require.Equal(t, ModeReadOnly, stored.Mode)
	got, err := svc.Get(ctx, id)
	require.NoError(t, err)
	for _, k := range []string{"external_id", "role_arn", "aws_access_key_id", "aws_secret_access_key", "aws_session_token"} {
		require.Equal(t, parent.Config[k], got.Config[k])
	}
	require.Equal(t, "10.0.0.0/8", got.Config["endpoint_allow_cidrs"])
	tester := &fakeK8sTester{}
	svc.WithKubernetesTester(tester)
	_, err = svc.TestKubernetes(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "secret-id", tester.cfg["external_id"])
	_, err = svc.ReconcileDiscoveredEKS(ctx, parent.ID, nil, false)
	require.NoError(t, err)
	require.True(t, repo.rows[id].Enabled)
	result, err = svc.ReconcileDiscoveredEKS(ctx, parent.ID, nil, true)
	require.NoError(t, err)
	require.Equal(t, 1, result.Disabled)
	require.False(t, repo.rows[id].Enabled)
	require.True(t, repo.rows[manual.ID].Enabled)
	result, err = svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{cluster("new")}, true)
	require.NoError(t, err)
	require.Equal(t, 1, result.Enabled)
	require.True(t, repo.rows[id].Enabled)
	require.Empty(t, result.CreatedIDs)
	decl := EnvironmentDeclaration{Default: "prod"}
	require.NoError(t, svc.SetEnvironment(ctx, parent.ID, decl))
	require.Equal(t, decl, repo.rows[id].Environment)
	covered, err := svc.EKSRetirementCovered(ctx, parent.ID, map[string]string{"eu-west-1": "111111111111"})
	require.NoError(t, err)
	require.True(t, covered)
	covered, err = svc.EKSRetirementCovered(ctx, parent.ID, map[string]string{"eu-west-1": "222222222222"})
	require.NoError(t, err)
	require.False(t, covered)
}

func TestEKSDiscoveryOrgParentResolvesGrandparent(t *testing.T) {
	svc, _, disc, org := newOrgFixture(t, map[string]string{OrgKeyHubAuth: HubAuthAccessKey, OrgKeyHubRoleARN: testHubRole, "aws_access_key_id": "key", "aws_secret_access_key": "secret", ConfigKeyDiscoverEKS: "true", ConfigKeyEKSEndpointAllowCIDRs: "10.0.0.0/8"})
	disc.accounts = []DiscoveredAccount{active("111111111111")}
	accounts, err := svc.ReconcileOrg(t.Context(), org.ID)
	require.NoError(t, err)
	require.Len(t, accounts.Created, 1)
	result, err := svc.ReconcileDiscoveredEKS(t.Context(), accounts.Created[0], []DiscoveredEKSCluster{cluster("new")}, false)
	require.NoError(t, err)
	require.Len(t, result.CreatedIDs, 1)
	stored, err := svc.getStored(t.Context(), result.CreatedIDs[0])
	require.NoError(t, err)
	for _, k := range childSecretKeys {
		require.Empty(t, stored.Config[k])
	}
	c, err := svc.Get(t.Context(), stored.ID)
	require.NoError(t, err)
	require.Equal(t, "key", c.Config["aws_access_key_id"])
	require.Equal(t, "secret", c.Config["aws_secret_access_key"])
	require.Equal(t, org.Config[OrgKeyExternalID], c.Config["external_id"])
	require.Equal(t, testHubRole, c.Config["hub_role_arn"])
	tester := &fakeK8sTester{}
	svc.WithKubernetesTester(tester)
	_, err = svc.TestKubernetes(t.Context(), stored.ID)
	require.NoError(t, err)
	require.Equal(t, org.Config[OrgKeyExternalID], tester.cfg["external_id"])
}

func TestEKSDiscoveryValidationAndOptIn(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := t.Context()
	for _, cfg := range []map[string]string{{ConfigKeyDiscoverEKS: "yes"}, {ConfigKeyEKSEndpointAllowCIDRs: "bad"}} {
		cfg["region"], cfg["role_arn"] = "eu-west-1", "arn:aws:iam::111111111111:role/r"
		_, err := svc.Create(ctx, TypeAWS, "bad", cfg, "")
		require.ErrorIs(t, err, ErrInvalidConfig)
	}
	parent, err := svc.Create(ctx, TypeAWS, "account", map[string]string{"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/r"}, "")
	require.NoError(t, err)
	result, err := svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{cluster("new")}, true)
	require.NoError(t, err)
	require.Empty(t, result.CreatedIDs)
	_, err = svc.Create(ctx, TypeKubernetes, "manual", map[string]string{ChildKeyAWSConnectorID: parent.ID}, "")
	require.ErrorIs(t, err, ErrManagedChild)
	for _, key := range childSecretKeys {
		require.ErrorIs(t, checkChildConfig(map[string]string{key: "secret"}), ErrChildStoresSecret)
	}
	require.Len(t, repo.rows, 1)
}

func TestEKSDiscoveryInvalidInputCannotRetireChildren(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := t.Context()
	parent, err := svc.Create(ctx, TypeAWS, "parent", map[string]string{"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/r", ConfigKeyDiscoverEKS: "true"}, "")
	require.NoError(t, err)
	result, err := svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{cluster("present")}, true)
	require.NoError(t, err)
	id := result.CreatedIDs[0]
	_, err = svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{{ARN: "broken", Name: "other", Region: "eu-west-1"}}, true)
	require.Error(t, err)
	require.True(t, repo.rows[id].Enabled)
}

func TestEKSChildRefusesStoredSecretAndMissingParent(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := t.Context()
	cfg := map[string]string{ChildKeyAWSConnectorID: "missing", KubernetesKeyMode: "eks", "region": "eu-west-1", "cluster_name": "new", "external_id": "secret"}
	row, err := repo.Create(ctx, Connector{Type: TypeKubernetes, Name: "child", Enabled: true}, func(id string) ([]byte, error) { return svc.encryptConfig(id, cfg) })
	require.NoError(t, err)
	_, err = svc.Get(ctx, row.ID)
	require.ErrorIs(t, err, ErrChildStoresSecret)
	delete(cfg, "external_id")
	enc, err := svc.encryptConfig(row.ID, cfg)
	require.NoError(t, err)
	require.NoError(t, repo.UpdateConfig(ctx, row.ID, enc))
	_, err = svc.Get(ctx, row.ID)
	require.ErrorIs(t, err, ErrNotFound)
}

func TestEKSDiscoveryLegacyScopeConflictNeverTouchesManagedChild(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := t.Context()
	parent, err := svc.Create(ctx, TypeAWS, "account", map[string]string{"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/r", ConfigKeyDiscoverEKS: "true"}, "")
	require.NoError(t, err)
	result, err := svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{cluster("shared")}, false)
	require.NoError(t, err)
	id := result.CreatedIDs[0]
	require.NoError(t, repo.SetEnabled(ctx, id, false))
	_, err = repo.Create(ctx, Connector{Type: TypeKubernetes, Name: "legacy", Enabled: true}, func(id string) ([]byte, error) {
		return svc.encryptConfig(id, map[string]string{"cluster_name": "shared"})
	})
	require.NoError(t, err)
	for i := 0; i < 10; i++ {
		result, err = svc.ReconcileDiscoveredEKS(ctx, parent.ID, []DiscoveredEKSCluster{cluster("shared")}, false)
		require.NoError(t, err)
		require.Equal(t, 1, result.AlreadyCovered)
		require.False(t, repo.rows[id].Enabled)
	}
}

func TestSetEKSDiscovery_PreservesCredentialsAndAudits(t *testing.T) {
	svc, a := newAuditedService(t)
	ctx := t.Context()
	awsConn, err := svc.Create(ctx, TypeAWS, "prod", map[string]string{
		"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/reader",
		"external_id": "secret-id", "aws_access_key_id": "AKIATEST", "aws_secret_access_key": "secret-key",
	}, "")
	require.NoError(t, err)
	k8sConn, err := svc.Create(ctx, TypeKubernetes, "k8s", map[string]string{"cluster_name": "c"}, "")
	require.NoError(t, err)
	a.rows = nil

	// Refusals write no audit row and leave config untouched.
	require.ErrorIs(t, svc.SetEKSDiscovery(ctx, "missing", true, "", "admin-1"), ErrNotFound)
	require.ErrorIs(t, svc.SetEKSDiscovery(ctx, k8sConn.ID, true, "", "admin-1"), ErrInvalidConfig)
	require.ErrorIs(t, svc.SetEKSDiscovery(ctx, awsConn.ID, true, "not-a-cidr", "admin-1"), ErrInvalidConfig)
	require.ErrorIs(t, svc.SetEKSDiscovery(ctx, awsConn.ID, true, "169.254.0.0/16", "admin-1"), ErrInvalidConfig)
	require.ErrorIs(t, svc.SetEKSDiscovery(ctx, awsConn.ID, true, "0.0.0.0/0", "admin-1"), ErrInvalidConfig)
	require.Empty(t, a.rows)

	// Enable with private endpoint CIDRs.
	require.NoError(t, svc.SetEKSDiscovery(ctx, awsConn.ID, true, " 10.0.0.0/8, 172.16.0.0/12 ", "admin-1"))
	got, err := svc.Get(ctx, awsConn.ID)
	require.NoError(t, err)
	require.Equal(t, "true", got.Config[ConfigKeyDiscoverEKS])
	require.Equal(t, "10.0.0.0/8, 172.16.0.0/12", got.Config[ConfigKeyEKSEndpointAllowCIDRs])
	// Credentials and unrelated keys remain intact.
	require.Equal(t, "eu-west-1", got.Config["region"])
	require.Equal(t, "arn:aws:iam::111111111111:role/reader", got.Config["role_arn"])
	require.Equal(t, "secret-id", got.Config["external_id"])
	require.Equal(t, "AKIATEST", got.Config["aws_access_key_id"])
	require.Equal(t, "secret-key", got.Config["aws_secret_access_key"])

	// Disable and clear CIDRs.
	require.NoError(t, svc.SetEKSDiscovery(ctx, awsConn.ID, false, "", "admin-1"))
	got, err = svc.Get(ctx, awsConn.ID)
	require.NoError(t, err)
	require.Equal(t, "false", got.Config[ConfigKeyDiscoverEKS])
	_, hasCIDRs := got.Config[ConfigKeyEKSEndpointAllowCIDRs]
	require.False(t, hasCIDRs)

	require.Len(t, a.rows, 2)
	require.Equal(t, AuditActionEKSDiscoveryChange, a.rows[0].action)
	require.Equal(t, AuditTargetConnector, a.rows[0].targetType)
	require.Equal(t, awsConn.ID, a.rows[0].targetID)
	require.Equal(t, "admin-1", a.rows[0].details["by"])
	require.Equal(t, map[string]any{"enabled": false, "allow_cidrs": ""}, a.rows[0].details["before"])
	require.Equal(t, map[string]any{"enabled": true, "allow_cidrs": "10.0.0.0/8, 172.16.0.0/12"}, a.rows[0].details["after"])
	require.Equal(t, map[string]any{"enabled": true, "allow_cidrs": "10.0.0.0/8, 172.16.0.0/12"}, a.rows[1].details["before"])
	require.Equal(t, map[string]any{"enabled": false, "allow_cidrs": ""}, a.rows[1].details["after"])
}

func TestSetEKSDiscoveryHandler_AndListExposure(t *testing.T) {
	h, _ := newTestHandler(t)
	ctx := t.Context()
	c, err := h.svc.Create(ctx, TypeAWS, "acme", map[string]string{
		"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/r", "external_id": "super-secret",
	}, "")
	require.NoError(t, err)
	k8s, err := h.svc.Create(ctx, TypeKubernetes, "k8s", map[string]string{"cluster_name": "c"}, "")
	require.NoError(t, err)

	put := func(id, body string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/connectors/"+id+"/eks-discovery", strings.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.SetEKSDiscovery(rec, req)
		return rec.Code
	}
	require.Equal(t, http.StatusNoContent, put(c.ID, `{"enabled":true,"eks_endpoint_allow_cidrs":"10.0.0.0/8"}`))
	require.Equal(t, http.StatusBadRequest, put(c.ID, `{}`))
	require.Equal(t, http.StatusBadRequest, put(c.ID, `{"enabled":true,"unknown":1}`))
	require.Equal(t, http.StatusBadRequest, put(c.ID, `{"enabled":true,"eks_endpoint_allow_cidrs":"bad"}`))
	require.Equal(t, http.StatusBadRequest, put(k8s.ID, `{"enabled":true}`))
	require.Equal(t, http.StatusNotFound, put("missing", `{"enabled":true}`))

	req := httptest.NewRequest(http.MethodGet, "/api/connectors", nil)
	rec := httptest.NewRecorder()
	h.List(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotContains(t, rec.Body.String(), "super-secret")
	var list []ConnectorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	var found bool
	for _, item := range list {
		if item.ID == c.ID {
			found = true
			require.True(t, item.DiscoverEKS)
			require.Equal(t, "10.0.0.0/8", item.EKSEndpointAllowCIDRs)
		}
	}
	require.True(t, found)
}
