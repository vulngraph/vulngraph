package explore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// adminGraph answers the admin query with no rows and the unconfirmed count
// with rows (or err), recording what ran.
type adminGraph struct {
	rows []map[string]any
	err  error
	ran  []string
}

// RunCypher honours maxNodes as the engine does for a tabular result: rows
// past the cap are cut and the result is marked truncated.
func (g *adminGraph) RunCypher(_ context.Context, q string, maxNodes, _ int) (Result, error) {
	g.ran = append(g.ran, q)
	if q != AdminUnconfirmedCountQuery {
		return Result{}, nil
	}
	if g.err != nil {
		return Result{}, g.err
	}
	rows, truncated := g.rows, false
	if len(rows) > maxNodes {
		rows, truncated = rows[:maxNodes], true
	}
	return Result{Columns: []string{"type", "n"}, Rows: rows, Truncated: truncated}, nil
}

const adminCypher = "MATCH (r:IamRole) WHERE r.admin_known = 1 AND r.is_admin = 1 RETURN r LIMIT 50"

// An admin question answered with the role admin signal carries the roles and
// users whose admin is unconfirmed; any other question does not ask.
func TestTranslateAndRunCypher_CountsUnconfirmedAdmins(t *testing.T) {
	for _, tc := range []struct {
		name, question, cypher string
		graph                  *adminGraph
		want                   *AdminUnconfirmed
	}{
		{"roles and users", "which roles are admin", adminCypher,
			&adminGraph{rows: []map[string]any{{"type": "iam_role", "n": float64(3)}, {"type": "iam_user", "n": int64(2)}}},
			&AdminUnconfirmed{Known: true, Roles: 3, Users: 2}},
		{"none", "which roles are admin", adminCypher, &adminGraph{}, &AdminUnconfirmed{Known: true}},
		{"a cut count is unknown, never a partial one", "which roles are admin", adminCypher,
			&adminGraph{rows: manyTypeRows(adminUnconfirmedCaps + 1)}, &AdminUnconfirmed{}},
		{"the count failed is unknown, never zero", "which roles are admin", adminCypher,
			&adminGraph{err: errors.New("engine down")}, &AdminUnconfirmed{}},
		{"an unreadable count is unknown", "which roles are admin", adminCypher,
			&adminGraph{rows: []map[string]any{{"type": "iam_role", "n": "three"}}}, &AdminUnconfirmed{}},
		{"not an admin question", "which roles can escalate", "MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r", &adminGraph{}, nil},
		{"admin of permission sets only", "admin permission sets", "MATCH (ps:PermissionSet) WHERE ps.grants_admin = 1 RETURN ps", &adminGraph{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewService(&fakeRepo{}, WithCypherTranslator(fixedCypherTranslator{q: tc.cypher}))
			_, tr, err := svc.TranslateAndRunCypher(context.Background(), tc.graph, tc.question, 0, 0)
			require.NoError(t, err)
			require.Equal(t, tc.want, tr.AdminUnconfirmed)
			if tc.want == nil {
				require.NotContains(t, tc.graph.ran, AdminUnconfirmedCountQuery)
			}
		})
	}
}

func manyTypeRows(n int) []map[string]any {
	rows := make([]map[string]any, n)
	for i := range rows {
		rows[i] = map[string]any{"type": "iam_role", "n": float64(1)}
	}
	return rows
}

// The note says how many hold admin policies, that admin is unconfirmed and
// why; it never says they are admin, and an unread count is never "none".
func TestAdminUnconfirmed_Note(t *testing.T) {
	require.Equal(t, "across the estate (not narrowed to this question's filters), 3 roles have admin policies; "+
		"admin unconfirmed because SCPs were not read (admin_unless_scp = 1), so they are not counted as admin",
		AdminUnconfirmed{Known: true, Roles: 3}.Note())
	require.Contains(t, AdminUnconfirmed{Known: true, Roles: 1, Users: 2}.Note(), "1 role and 2 users have admin policies")
	require.Contains(t, AdminUnconfirmed{Known: true, Users: 1}.Note(), "1 user has admin policies")
	require.Empty(t, AdminUnconfirmed{Known: true}.Note())
	require.Contains(t, AdminUnconfirmed{}.Note(), "could not be read")
}

// POST /api/graph/cypher carries the note MCP run_cypher does: an admin
// filter says how many principals it cannot match, an unread count says so,
// and any other query carries no warnings.
func TestCypherHandler_CarriesUnconfirmedAdminWarning(t *testing.T) {
	post := func(g *adminGraph, q string) []string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"query": q})
		rec := httptest.NewRecorder()
		NewHandler(NewService(&fakeRepo{}), g).Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(string(body))))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got struct {
			Warnings []string `json:"warnings"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		return got.Warnings
	}
	counted := &adminGraph{rows: []map[string]any{{"type": "iam_role", "n": float64(2)}}}
	require.Equal(t, []string{AdminUnconfirmed{Known: true, Roles: 2}.Note()}, post(counted, adminCypher))
	require.Equal(t, []string{AdminUnconfirmed{}.Note()}, post(&adminGraph{err: errors.New("engine down")}, adminCypher),
		"an unread count is a warning, never silence")
	require.Empty(t, post(&adminGraph{}, adminCypher), "no unconfirmed admins: nothing to say")
	plain := &adminGraph{rows: counted.rows}
	require.Empty(t, post(plain, "MATCH (a:Asset) RETURN a LIMIT 5"))
	require.NotContains(t, plain.ran, AdminUnconfirmedCountQuery, "a query without the admin filter costs no count")
}

func TestNL_CarriesUnconfirmedAdmins(t *testing.T) {
	g := &adminGraph{rows: []map[string]any{{"type": "iam_role", "n": float64(4)}}}
	h := NewHandler(NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: CypherTranslation{Cypher: adminCypher}})), g)
	rec := postNL(t, h, "which roles are admin")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		AdminUnconfirmed map[string]any `json:"admin_unconfirmed"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, true, got.AdminUnconfirmed["known"])
	require.Equal(t, float64(4), got.AdminUnconfirmed["roles"])
	require.Contains(t, got.AdminUnconfirmed["note"], "4 roles have admin policies; admin unconfirmed because SCPs were not read")
}
