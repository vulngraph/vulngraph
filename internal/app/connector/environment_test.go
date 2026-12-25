package connector

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestEnvironmentDeclaration_Validate(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    EnvironmentDeclaration
		ok   bool
	}{
		{"empty", EnvironmentDeclaration{}, true},
		{"default only", EnvironmentDeclaration{Default: asset.EnvStaging}, true},
		{"accounts", EnvironmentDeclaration{Accounts: map[string]asset.Environment{"123456789012": asset.EnvProd, "acme-dev-1": asset.EnvDev}}, true},
		{"unknown is not a declaration", EnvironmentDeclaration{Default: asset.EnvUnknown}, false},
		{"a synonym is not a declaration", EnvironmentDeclaration{Default: "production"}, false},
		{"account value", EnvironmentDeclaration{Accounts: map[string]asset.Environment{"123456789012": "qa"}}, false},
		{"empty account value", EnvironmentDeclaration{Accounts: map[string]asset.Environment{"123456789012": ""}}, false},
		{"empty account key", EnvironmentDeclaration{Accounts: map[string]asset.Environment{"": asset.EnvProd}}, false},
		{"account key with spaces", EnvironmentDeclaration{Accounts: map[string]asset.Environment{"my account": asset.EnvProd}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.d.Validate()
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrInvalidEnvironment)
		})
	}

	many := map[string]asset.Environment{}
	for i := 0; i <= MaxDeclaredAccounts; i++ {
		many[fmt.Sprintf("%012d", i)] = asset.EnvDev
	}
	require.ErrorIs(t, EnvironmentDeclaration{Accounts: many}.Validate(), ErrInvalidEnvironment)
}

func TestConnector_DeclaredEnvironment(t *testing.T) {
	own := EnvironmentDeclaration{Default: asset.EnvStaging, Accounts: map[string]asset.Environment{"111111111111": asset.EnvProd}}
	parent := EnvironmentDeclaration{Default: asset.EnvDev, Accounts: map[string]asset.Environment{"222222222222": asset.EnvProd}}
	for _, tc := range []struct {
		name    string
		c       Connector
		account string
		env     asset.Environment
		source  string
		ok      bool
	}{
		{"nothing declared", Connector{}, "111111111111", "", "", false},
		{"account entry wins over the default", Connector{Environment: own}, "111111111111", asset.EnvProd, asset.EnvSourceConnectorAccount, true},
		{"other accounts take the default", Connector{Environment: own}, "999999999999", asset.EnvStaging, asset.EnvSourceConnector, true},
		{"an asset with no account takes the default", Connector{Environment: own}, "", asset.EnvStaging, asset.EnvSourceConnector, true},
		{"a child's own declaration wins over its organization's", Connector{Environment: own, InheritedEnvironment: parent}, "222222222222", asset.EnvStaging, asset.EnvSourceConnector, true},
		{"an undeclared child takes its organization's account entry", Connector{InheritedEnvironment: parent}, "222222222222", asset.EnvProd, asset.EnvSourceConnectorAccount, true},
		{"then its organization's default", Connector{InheritedEnvironment: parent}, "333333333333", asset.EnvDev, asset.EnvSourceConnector, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, source, ok := tc.c.DeclaredEnvironment(tc.account)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.env, env)
			require.Equal(t, tc.source, source)
		})
	}
}

func TestEnvironmentFromColumns_DropsWhatIsNotADeclaration(t *testing.T) {
	d := environmentFromColumns("staging", []byte(`{"123456789012":"prod","bad key":"dev","222222222222":"qa"}`))
	require.Equal(t, EnvironmentDeclaration{Default: asset.EnvStaging, Accounts: map[string]asset.Environment{"123456789012": asset.EnvProd}}, d)
	require.Equal(t, EnvironmentDeclaration{}, environmentFromColumns("production", []byte(`not json`)),
		"an unreadable declaration declares nothing, so the asset stays unknown")
}

func TestSetEnvironment_IsAuditedAndReachesChildren(t *testing.T) {
	svc, repo, disc, org := newOrgFixture(t, nil)
	a := &fakeAudit{}
	svc.WithAudit(a)
	disc.accounts = []DiscoveredAccount{active("222222222222")}
	ctx := context.Background()
	_, err := svc.ReconcileOrg(ctx, org.ID)
	require.NoError(t, err)
	a.rows = nil

	decl := EnvironmentDeclaration{Default: asset.EnvStaging, Accounts: map[string]asset.Environment{"222222222222": asset.EnvProd}}
	require.NoError(t, svc.SetEnvironment(ctx, org.ID, decl))
	require.Equal(t, []auditRow{{AuditActionEnvironmentChange, AuditTargetConnector, org.ID, map[string]any{
		"before": map[string]any{"environment": "", "accounts": map[string]string{}},
		"after":  map[string]any{"environment": "staging", "accounts": map[string]string{"222222222222": "prod"}},
	}}}, a.rows)

	child, err := svc.Get(ctx, accountRow(t, repo, org.ID, "222222222222").ChildConnectorID)
	require.NoError(t, err)
	env, source, ok := child.DeclaredEnvironment("222222222222")
	require.True(t, ok)
	require.Equal(t, asset.EnvProd, env)
	require.Equal(t, asset.EnvSourceConnectorAccount, source)

	require.ErrorIs(t, svc.SetEnvironment(ctx, org.ID, EnvironmentDeclaration{Default: "live"}), ErrInvalidEnvironment)
	require.ErrorIs(t, svc.SetEnvironment(ctx, "missing", decl), ErrNotFound)
	require.Len(t, a.rows, 1, "a refused change writes no row")
}

func TestSetEnvironmentHandler(t *testing.T) {
	h, _ := newTestHandler(t)
	c, err := h.svc.Create(context.Background(), TypeAWS, "acme", awsConfig, "")
	require.NoError(t, err)
	put := func(id, body string) int {
		req := httptest.NewRequest(http.MethodPut, "/api/connectors/"+id+"/environment", strings.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h.SetEnvironment(rec, req)
		return rec.Code
	}

	require.Equal(t, http.StatusNoContent, put(c.ID, `{"environment":"staging","account_environments":{"123456789012":"prod"}}`))
	got, err := h.svc.Get(context.Background(), c.ID)
	require.NoError(t, err)
	resp := ToResponse(got)
	require.Equal(t, "staging", resp.Environment)
	require.Equal(t, map[string]string{"123456789012": "prod"}, resp.AccountEnvironments)

	require.Equal(t, http.StatusBadRequest, put(c.ID, `{"environment":"production"}`), "only prod, staging or dev")
	require.Equal(t, http.StatusBadRequest, put(c.ID, `{"account_environments":{"123456789012":"unknown"}}`))
	require.Equal(t, http.StatusBadRequest, put(c.ID, `{"env":"prod"}`), "an unknown field is refused, not ignored")
	require.Equal(t, http.StatusNotFound, put("ghost", `{"environment":"dev"}`))

	require.Equal(t, http.StatusNoContent, put(c.ID, `{"environment":"","account_environments":{}}`), "clearing is allowed")
	got, err = h.svc.Get(context.Background(), c.ID)
	require.NoError(t, err)
	require.True(t, got.Environment.Empty())
	require.Equal(t, map[string]string{}, ToResponse(got).AccountEnvironments, "never null on the wire")
}
