package connector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func eksConfig(extra map[string]string) map[string]string {
	cfg := map[string]string{"mode": "eks", "region": "eu-west-1", "cluster_name": "example-cluster"}
	for k, v := range extra {
		cfg[k] = v
	}
	return cfg
}

func TestValidateKubernetesConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  map[string]string
		ok   bool
	}{
		{"in-cluster default", nil, true},
		{"in-cluster named", map[string]string{"cluster_name": "region/prod", "kube_system_uid": "u"}, true},
		{"in-cluster with an eks key is a forgotten mode", map[string]string{"region": "eu-west-1"}, false},
		{"unknown mode", map[string]string{"mode": "kubeconfig"}, false},
		{"eks minimal", eksConfig(nil), true},
		{"eks full", eksConfig(map[string]string{
			"cluster_arn": "arn:aws:eks:eu-west-1:111111111111:cluster/example-cluster",
			"role_arn":    "arn:aws:iam::111111111111:role/vulngraph-eks-reader", "external_id": "ext-123",
			"endpoint_allow_cidrs": "10.0.0.0/16",
		}), true},
		{"eks without region", eksConfig(map[string]string{"region": ""}), false},
		{"eks without cluster", eksConfig(map[string]string{"cluster_name": ""}), false},
		{"eks bad cluster name", eksConfig(map[string]string{"cluster_name": "a/b"}), false},
		{"arn of another cluster", eksConfig(map[string]string{"cluster_arn": "arn:aws:eks:eu-west-1:111111111111:cluster/other"}), false},
		{"arn in another region", eksConfig(map[string]string{"cluster_arn": "arn:aws:eks:us-east-1:111111111111:cluster/example-cluster"}), false},
		{"bad role", eksConfig(map[string]string{"role_arn": "vulngraph"}), false},
		{"allow list opening the metadata range", eksConfig(map[string]string{"endpoint_allow_cidrs": "169.254.0.0/16"}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateKubernetesConfig(tc.cfg)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalidConfig)
			}
		})
	}
}

// A remote EKS connector and an in-cluster one share the scope machinery: the
// same cluster_name is one scope, so the second cannot claim it.
func TestEKSConnectorCannotTakeAnInClusterScope(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := t.Context()
	_, err := svc.Create(ctx, TypeKubernetes, "local", map[string]string{"cluster_name": "example-cluster"}, "")
	require.NoError(t, err)
	_, err = svc.Create(ctx, TypeKubernetes, "remote", eksConfig(nil), "")
	require.ErrorIs(t, err, ErrKubernetesScopeConflict)
	_, err = svc.Create(ctx, TypeKubernetes, "remote", eksConfig(map[string]string{"region": "bogus"}), "")
	require.ErrorIs(t, err, ErrInvalidConfig)
}

type fakeK8sTester struct{ cfg map[string]string }

func (f *fakeK8sTester) TestEKS(_ context.Context, cfg map[string]string) []ConnectionCheck {
	f.cfg = cfg
	return []ConnectionCheck{{Name: "aws_identity", OK: true, Detail: "arn:aws:iam::111111111111:role/r"},
		{Name: "describe_cluster", OK: false, Detail: "eks:DescribeCluster denied"}}
}

func TestTestConnectionHandler_EKS(t *testing.T) {
	h, _, _, _ := newOrgHandler(t) // serve wires both testers
	tester := &fakeK8sTester{}
	h.svc.WithKubernetesTester(tester)
	c, err := h.svc.Create(t.Context(), TypeKubernetes, "remote", eksConfig(nil), "")
	require.NoError(t, err)
	local, err := h.svc.Create(t.Context(), TypeKubernetes, "local", nil, "")
	require.NoError(t, err)

	run := func(id string, role auth.Role) *httptest.ResponseRecorder {
		req := asRole(httptest.NewRequest(http.MethodPost, "/api/connectors/"+id+"/test", nil), role)
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		auth.RequireRole(auth.RoleAdmin, h.TestConnection)(rec, req)
		return rec
	}

	rec := run(c.ID, auth.RoleAdmin)
	require.Equal(t, http.StatusOK, rec.Code)
	var got kubernetesTestResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.False(t, got.OK, "one failed step fails the test")
	require.Len(t, got.Checks, 2)
	require.Equal(t, "example-cluster", tester.cfg["cluster_name"])

	rec = run(local.ID, auth.RoleAdmin)
	require.Equal(t, http.StatusBadRequest, rec.Code, "an in-cluster connector has no remote test")
	require.True(t, strings.Contains(rec.Body.String(), "eks mode"))

	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleAnalyst} {
		require.Equal(t, http.StatusForbidden, run(c.ID, role).Code)
	}
}
