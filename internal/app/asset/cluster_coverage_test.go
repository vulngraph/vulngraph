package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func (f *fakeRepo) ListClusterCoverageAssets(_ context.Context, limit int) ([]Asset, bool, error) {
	var out []Asset
	for _, a := range f.assets {
		if slices.Contains(clusterCoverageTypes, a.Type) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out[:min(len(out), limit)], len(out) > limit, nil
}

// Placeholder identities: no real account, cluster or issuer.
const (
	testIssuer      = "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000001"
	otherIssuer     = "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000002"
	testEKSID       = "arn:aws:eks:eu-west-1:111111111111:cluster/example"
	testClusterUID  = "00000000-0000-0000-0000-000000000001"
	testConnectorID = "00000000-0000-0000-0000-0000000000aa"
)

var coverageNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func eksCluster(issuer string) Asset {
	meta := map[string]string{}
	if issuer != "" {
		meta["oidc_issuer"] = issuer
	}
	return Asset{ID: testEKSID, Name: "example", Type: "eks_cluster", AccountID: "111111111111", Region: "eu-west-1", Metadata: meta, LastSeen: coverageNow}
}

func k8sCluster(scope, issuer, uid string, lastSeen time.Time) Asset {
	return Asset{ID: scope + "/cluster", Name: scope, Type: k8sType, LastSeen: lastSeen,
		Metadata: map[string]string{"configured_name": scope, "oidc_issuer": issuer, "kube_system_uid": uid}}
}

func healthyScope(scope string) KubernetesScope {
	return KubernetesScope{Scope: scope, KubeSystemUID: testClusterUID, ConnectorID: testConnectorID, ConnectorName: "prod-k8s", Enabled: true, Listed: true}
}

// TestDeriveClusterCoverage is the coverage rule's table: a managed cluster is
// covered only when a verified, enabled, healthy connector's listing of the
// same physical cluster is current.
func TestDeriveClusterCoverage(t *testing.T) {
	fresh := coverageNow.Add(-time.Hour)
	failing := healthyScope("example")
	failing.Listed, failing.ListingNote = false, "last sync error: list pods: forbidden"
	disabled := healthyScope("example")
	disabled.Enabled = false
	unverified := healthyScope("example")
	unverified.KubeSystemUID = ""
	deleted := KubernetesScope{Scope: "example", KubeSystemUID: testClusterUID}
	otherUID := healthyScope("example")
	otherUID.KubeSystemUID = "00000000-0000-0000-0000-000000000009"

	cases := []struct {
		name    string
		cluster Asset
		k8s     []Asset
		scopes  []KubernetesScope
		want    ClusterCoverageState
		reason  string
		detail  string
	}{
		{name: "covered", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{healthyScope("example")}, want: ClusterCovered, detail: "lists the cluster's workloads"},
		{name: "issuer matches case and trailing slash", cluster: eksCluster(testIssuer + "/"), k8s: []Asset{k8sCluster("example", "HTTPS://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE0000000000000000000000001", testClusterUID, fresh)},
			scopes: []KubernetesScope{healthyScope("example")}, want: ClusterCovered},
		{name: "uncovered: no Kubernetes cluster at all", cluster: eksCluster(testIssuer),
			want: ClusterNoConnector, reason: ReasonNoKubernetesConnector, detail: "no Kubernetes connector has listed"},
		{name: "issuer mismatch: same cluster_name proves nothing", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", otherIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{healthyScope("example")}, want: ClusterNoConnector, reason: ReasonNoKubernetesConnector},
		{name: "issuer not read", cluster: eksCluster(""), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{healthyScope("example")}, want: ClusterNoConnector, detail: "OIDC issuer was not read"},
		{name: "failed listing", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{failing}, want: ClusterListingFailed, reason: ReasonListingFailed, detail: "forbidden"},
		{name: "stale listing", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, coverageNow.Add(-72*time.Hour))},
			scopes: []KubernetesScope{healthyScope("example")}, want: ClusterListingFailed, reason: ReasonListingFailed, detail: "last listed the cluster"},
		{name: "scope never verified", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{unverified}, want: ClusterListingFailed, detail: "has not verified"},
		{name: "disabled", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{disabled}, want: ClusterConnectorDisabled, reason: ReasonConnectorDisabled},
		{name: "owner deleted", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{deleted}, want: ClusterNoConnector, detail: "no longer exists"},
		{name: "unregistered scope", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			want: ClusterNoConnector},
		{name: "scope verified against another cluster", cluster: eksCluster(testIssuer), k8s: []Asset{k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{otherUID}, want: ClusterNoConnector, detail: "different cluster"},
		{name: "best candidate wins", cluster: eksCluster(testIssuer),
			k8s:    []Asset{k8sCluster("old", testIssuer, testClusterUID, fresh), k8sCluster("example", testIssuer, testClusterUID, fresh)},
			scopes: []KubernetesScope{{Scope: "old"}, healthyScope("example")}, want: ClusterCovered},
		{name: "gke by cloud cluster id", cluster: Asset{ID: "proj/gke/europe-west1/example", Type: "gke_cluster"},
			k8s:    []Asset{{ID: "example/cluster", Type: k8sType, LastSeen: fresh, Metadata: map[string]string{"cloud_cluster_id": "proj/gke/europe-west1/example", "kube_system_uid": testClusterUID}}},
			scopes: []KubernetesScope{healthyScope("example")}, want: ClusterCovered},
		{name: "aks cannot be matched yet", cluster: Asset{ID: "/subscriptions/x/aks/example", Type: "azure_aks_cluster"},
			want: ClusterNoConnector, detail: "cannot match an AKS cluster"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DeriveClusterCoverage([]Asset{tc.cluster}, tc.k8s, tc.scopes, coverageNow)
			require.Len(t, got, 1)
			c := got[0]
			assert.Equal(t, tc.want, c.State)
			assert.Equal(t, tc.want == ClusterCovered, c.Covered())
			if tc.reason != "" {
				assert.Equal(t, tc.reason, c.Reason)
			}
			if tc.detail != "" {
				assert.Contains(t, c.Detail, tc.detail)
			}
			if c.Covered() {
				assert.Empty(t, c.Reason)
				assert.Empty(t, c.Guidance)
				assert.Empty(t, c.UncoveredBlastReason())
			} else {
				assert.NotEmpty(t, c.Guidance, "an uncovered cluster names what to do")
				assert.Contains(t, c.UncoveredBlastReason(), "workloads were not read")
			}
		})
	}
}

// EKS can be read in-cluster or in remote mode; every other cluster type only
// in-cluster, so its guidance must not offer remote mode.
func TestDeriveClusterCoverage_NoConnectorGuidanceIsTrueToTheConnector(t *testing.T) {
	eks := DeriveClusterCoverage([]Asset{eksCluster(testIssuer)}, nil, nil, coverageNow)[0]
	assert.Equal(t, GuidanceConnectEKS, eks.Guidance)
	assert.Contains(t, eks.Guidance, "Connect a Kubernetes connector for this cluster")
	assert.Contains(t, eks.Guidance, "config.mode eks")
	assert.Contains(t, eks.Guidance, "in-cluster")
	gke := DeriveClusterCoverage([]Asset{{ID: "proj/gke/europe-west1/example", Type: "gke_cluster"}}, nil, nil, coverageNow)[0]
	assert.Equal(t, GuidanceConnectKubernetes, gke.Guidance)
	assert.Contains(t, gke.Guidance, "Remote mode reads EKS clusters only")
}

func TestDeriveClusterCoverage_UncoveredFirst(t *testing.T) {
	covered := eksCluster(testIssuer)
	covered.ID = "a-covered"
	uncovered := eksCluster(otherIssuer)
	uncovered.ID = "z-uncovered"
	got := DeriveClusterCoverage([]Asset{covered, uncovered},
		[]Asset{k8sCluster("example", testIssuer, testClusterUID, coverageNow)}, []KubernetesScope{healthyScope("example")}, coverageNow)
	require.Len(t, got, 2)
	assert.Equal(t, "z-uncovered", got[0].ClusterID)
	report := ClusterCoverageReport{Clusters: got}
	require.Len(t, report.Uncovered(), 1)
	c, ok := report.Of("a-covered")
	require.True(t, ok)
	assert.True(t, c.Covered())
}

func coverageService(t *testing.T, scopes []KubernetesScope, scopeErr error) (*Service, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	repo.assets[testEKSID] = eksCluster(testIssuer)
	k := k8sCluster("example", testIssuer, testClusterUID, coverageNow)
	repo.assets[k.ID] = k
	svc := NewService(repo).WithKubernetesScopes(func(context.Context) ([]KubernetesScope, error) { return scopes, scopeErr })
	svc.now = func() time.Time { return coverageNow }
	return svc, repo
}

func TestService_ClusterCoverage(t *testing.T) {
	svc, _ := coverageService(t, []KubernetesScope{healthyScope("example")}, nil)
	r, err := svc.ClusterCoverage(t.Context())
	require.NoError(t, err)
	require.Len(t, r.Clusters, 1, "the k8s_cluster is evidence, not a managed cluster")
	assert.True(t, r.Clusters[0].Covered())

	_, err = NewService(newFakeRepo()).ClusterCoverage(t.Context())
	require.ErrorIs(t, err, ErrClusterCoverageUnwired)

	failing, _ := coverageService(t, nil, errors.New("pg down"))
	_, err = failing.ClusterCoverage(t.Context())
	require.Error(t, err, "a failed scope read is an error, never covered")
}

// An uncovered cluster's unmeasured blast radius says its workloads were not
// read; a covered one keeps the plain reason, and a failed coverage read says
// whether they were read is unknown.
func TestBlastRadius_UncoveredClusterSaysWorkloadsWereNotRead(t *testing.T) {
	svc, _ := coverageService(t, nil, nil)
	_, err := svc.BlastRadiusDir(t.Context(), testEKSID, 0, DirAttack)
	require.ErrorIs(t, err, ErrBlastUnwalkable)
	reason := BlastUnwalkableReason(err)
	assert.Contains(t, reason, "its workloads were not read either ("+ReasonNoKubernetesConnector+")")
	assert.Contains(t, reason, "unknown")

	covered, _ := coverageService(t, []KubernetesScope{healthyScope("example")}, nil)
	_, err = covered.BlastRadiusDir(t.Context(), testEKSID, 0, DirAttack)
	require.ErrorIs(t, err, ErrBlastUnwalkable)
	assert.NotContains(t, BlastUnwalkableReason(err), "workloads were not read")

	failing, _ := coverageService(t, nil, errors.New("pg down"))
	_, err = failing.BlastRadiusDir(t.Context(), testEKSID, 0, DirAttack)
	require.ErrorIs(t, err, ErrBlastUnwalkable)
	assert.Contains(t, BlastUnwalkableReason(err), "whether its workloads were read is unknown")
}

func TestHandler_KubernetesCoverage(t *testing.T) {
	svc, repo := coverageService(t, nil, nil)
	second := eksCluster(otherIssuer)
	second.ID = "arn:aws:eks:eu-west-1:111111111111:cluster/second"
	repo.assets[second.ID] = second
	h := NewHandler(svc, nil)

	get := func(q string) (int, ClusterCoverageResponse) {
		w := httptest.NewRecorder()
		h.KubernetesCoverage(w, httptest.NewRequest(http.MethodGet, "/api/assets/kubernetes-coverage"+q, nil))
		var resp ClusterCoverageResponse
		if w.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		}
		return w.Code, resp
	}
	code, resp := get("")
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, 2, resp.Total)
	assert.Equal(t, 2, resp.Uncovered)
	require.Len(t, resp.Clusters, 2)
	assert.Equal(t, "no_connector", resp.Clusters[0].State)
	assert.Equal(t, ReasonNoKubernetesConnector, resp.Clusters[0].Reason)
	assert.Equal(t, GuidanceConnectEKS, resp.Clusters[0].Guidance)

	code, resp = get("?cluster_id=" + testEKSID)
	require.Equal(t, http.StatusOK, code)
	require.Len(t, resp.Clusters, 1)
	assert.Equal(t, 2, resp.Total, "counts stay whole under a filter")

	code, _ = get("?uncovered=maybe")
	assert.Equal(t, http.StatusBadRequest, code)

	w := httptest.NewRecorder()
	NewHandler(NewService(newFakeRepo()), nil).KubernetesCoverage(w, httptest.NewRequest(http.MethodGet, "/api/assets/kubernetes-coverage", nil))
	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
}

func TestClusterCoverageReport_CollectionGap(t *testing.T) {
	no := ClusterCoverage{AccountID: "1", State: ClusterNoConnector, Reason: ReasonNoKubernetesConnector}
	off := ClusterCoverage{AccountID: "2", State: ClusterConnectorDisabled, Reason: ReasonConnectorDisabled}
	ok := ClusterCoverage{AccountID: "2", State: ClusterCovered}
	cases := []struct {
		name   string
		report ClusterCoverageReport
		keep   func(ClusterCoverage) bool
		want   []string
	}{
		{"none known", ClusterCoverageReport{}, nil, nil},
		{"all covered", ClusterCoverageReport{Clusters: []ClusterCoverage{ok}}, nil, nil},
		{"all uncovered", ClusterCoverageReport{Clusters: []ClusterCoverage{no, off}}, nil,
			[]string{"any of the 2 known managed clusters (1 no Kubernetes connector for this cluster, 1 connector disabled)", "is not a count"}},
		{"some uncovered", ClusterCoverageReport{Clusters: []ClusterCoverage{no, ok}}, nil,
			[]string{"1 of the 2 known managed clusters", "leaves them out"}},
		{"kept accounts only", ClusterCoverageReport{Clusters: []ClusterCoverage{no, ok}}, func(c ClusterCoverage) bool { return c.AccountID == "2" }, nil},
		{"cut read", ClusterCoverageReport{Clusters: []ClusterCoverage{ok}, Truncated: true}, nil,
			[]string{"only some managed clusters", "more may be uncovered"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.report.CollectionGap(tc.keep)
			if tc.want == nil {
				require.Empty(t, got)
				return
			}
			for _, w := range tc.want {
				require.Contains(t, got, w)
			}
		})
	}
	require.True(t, IsKubernetesType("k8s_deployment"))
	require.False(t, IsKubernetesType("eks_cluster"))
}
