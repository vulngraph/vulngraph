package iacplan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func putPlan(t *testing.T, key *auth.APIKeyRecord, body string) *httptest.ResponseRecorder {
	t.Helper()
	h := NewHandler(NewService(&fakeAudit{}, fakeLimiter{}))
	req := httptest.NewRequest(http.MethodPut, "/api/iac/plan?fail_on=critical", strings.NewReader(body))
	if key != nil {
		req = req.WithContext(auth.ContextWithAPIKey(context.Background(), *key))
	}
	rec := httptest.NewRecorder()
	h.Put(rec, req)
	return rec
}

func TestPut_ReturnsFindings(t *testing.T) {
	rec := putPlan(t, &auth.APIKeyRecord{ID: "k1", Scope: auth.ScopeIaC, OwnerRole: auth.RoleAdmin}, plan)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"check_id":"aws-rds-publicly-accessible"`)
	require.Contains(t, rec.Body.String(), `"fail_on":"critical"`)
	require.NotContains(t, rec.Body.String(), "hunter2")
}

// The key's owner must still be an admin: a key a non-admin owns is refused.
func TestPut_NonAdmin_403(t *testing.T) {
	rec := putPlan(t, &auth.APIKeyRecord{ID: "k1", Scope: auth.ScopeIaC, OwnerRole: auth.RoleAnalyst}, plan)
	require.Equal(t, http.StatusForbidden, rec.Code)
	rec = putPlan(t, nil, plan)
	require.Equal(t, http.StatusForbidden, rec.Code, "a session cannot submit")
}

func TestPut_InvalidPlan_400(t *testing.T) {
	rec := putPlan(t, &auth.APIKeyRecord{ID: "k1", Scope: auth.ScopeIaC, OwnerRole: auth.RoleAdmin}, "nope")
	require.Equal(t, http.StatusBadRequest, rec.Code)
}
