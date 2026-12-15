package agentwork

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type listRepo struct {
	Repo
	ps []Proposal
}

func (r listRepo) ListProposals(context.Context, ProposalFilter) ([]Proposal, error) {
	return r.ps, nil
}

func listProposals(t *testing.T, svc *Service) []map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/agent/proposals", nil).WithContext(session("viewer"))
	rec := httptest.NewRecorder()
	NewHandler(svc).ListProposals(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	var out []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	return out
}

func TestListProposals_CarriesDisplayNames(t *testing.T) {
	svc := NewService(listRepo{ps: []Proposal{s3Proposal("p1", "c1", "f1")}}, planner{}).WithDirectory(newDirectory())
	got := listProposals(t, svc)
	require.Len(t, got, 1)
	assert.Equal(t, "triage-bot", got[0]["agent_name"])
	assert.Equal(t, "prod-aws", got[0]["connector_name"])
	assert.Equal(t, "payments", got[0]["account_label"])
	assert.Equal(t, "123456789012", got[0]["account_id"])
	assert.Equal(t, "Public S3 bucket", got[0]["finding_title"])
	assert.Equal(t, "critical", got[0]["finding_severity"])
	assert.Equal(t, "acme-public-reports", got[0]["resource_name"])
	assert.Equal(t, true, got[0]["display_known"])
	assert.Equal(t, "key:k1", got[0]["agent"], "the raw credential stays on the wire")
}

// An unresolved name is left out of the response, never sent as "".
func TestListProposals_UnresolvedNamesAreAbsent(t *testing.T) {
	dir := newDirectory()
	dir.conns, dir.finds = nil, nil
	svc := NewService(listRepo{ps: []Proposal{s3Proposal("p1", "c1", "f1")}}, planner{}).WithDirectory(dir)
	got := listProposals(t, svc)
	for _, k := range []string{"connector_name", "account_id", "account_label", "finding_title", "finding_severity"} {
		assert.NotContains(t, got[0], k)
	}
	assert.Equal(t, false, got[0]["display_known"])
	assert.Equal(t, "triage-bot", got[0]["agent_name"])

	dir.agents = nil
	got = listProposals(t, svc)
	assert.NotContains(t, got[0], "agent_name", "the owner email is not a stand-in for the name")
}
