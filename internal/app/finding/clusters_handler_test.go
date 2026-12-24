package finding

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The clusters endpoint hands its check filters to the repository, which
// applies them before the cluster cap; an unknown one is a 400.
func TestClustersHandler_PassesCheckFilters(t *testing.T) {
	h, repo := newTestHandler(nil)

	rec := httptest.NewRecorder()
	h.Clusters(rec, httptest.NewRequest(http.MethodGet,
		"/api/findings/clusters?source=cspm&category=audit&provider=gcp&q=flow+log&checks=a,b", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, Filter{Source: "cspm", Category: "audit", Provider: "gcp", Search: "flow log",
		CheckIDIn: []string{"a", "b"}}, repo.filter)

	rec = httptest.NewRecorder()
	h.Clusters(rec, httptest.NewRequest(http.MethodGet, "/api/findings/clusters?category=logs", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// A cluster shows a fix only when every instance carries it: the highest-scored
// instance's "no fixed version identified" must not stand as the group's fix
// beside an instance that names an upgrade.
func TestNewClustersResponse_FixOnlyWhenInstancesAgree(t *testing.T) {
	cases := []struct {
		name        string
		cluster     Cluster
		wantFix     string
		wantDiffers bool
	}{
		{"one shared fix", Cluster{Remediation: "Upgrade libbrotli1", Remediations: 1}, "Upgrade libbrotli1", false},
		{"fixes differ", Cluster{Remediation: "No fixed version identified for this package release", Remediations: 2}, "", true},
		{"no fix on any instance", Cluster{Remediations: 1}, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := NewClustersResponse([]Cluster{c.cluster}, 1).Items[0]
			assert.Equal(t, c.wantFix, got.Remediation)
			assert.Equal(t, c.wantDiffers, got.RemediationDiffers)
		})
	}
}
