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

// fakeCensus answers AdminCounts with counts (or err), counting reads.
type fakeCensus struct {
	counts AdminCounts
	err    error
	reads  *int
}

func (c fakeCensus) AdminCounts(context.Context) (AdminCounts, error) {
	if c.reads != nil {
		*c.reads++
	}
	return c.counts, c.err
}

// liveCensus is the census shape the audit found: 63 unconfirmed admins
// (32 approximate grants, 31 SCP-gated) and 508 not established.
var liveCensus = AdminCounts{
	Unconfirmed: map[string]int{"grant_unresolved": 32, "scps_unread": 31},
	Unknown:     map[string]int{"not_evaluated": 495, "policies_unread": 13},
}

// emptyGraph answers every query with nothing.
type emptyGraph struct{}

func (emptyGraph) RunCypher(context.Context, string, int, int) (Result, error) { return Result{}, nil }

const adminCypher = "MATCH (r:IamRole) WHERE r.admin_known = 1 AND r.is_admin = 1 RETURN r LIMIT 50"

// An admin question answered with the role admin signal carries the identity
// census's admin counts; any other question does not read the census.
func TestTranslateAndRunCypher_CountsUnconfirmedAdmins(t *testing.T) {
	for _, tc := range []struct {
		name, question, cypher string
		census                 AdminCensus
		want                   *AdminUnconfirmed
	}{
		{"the census's numbers", "which roles are admin", adminCypher, fakeCensus{counts: liveCensus},
			&AdminUnconfirmed{Known: true, AdminCounts: liveCensus}},
		{"none", "which roles are admin", adminCypher, fakeCensus{}, &AdminUnconfirmed{Known: true}},
		{"the census failed is unknown, never zero", "which roles are admin", adminCypher,
			fakeCensus{err: errors.New("clickhouse down")}, &AdminUnconfirmed{}},
		{"no census is unknown, never zero", "which roles are admin", adminCypher, nil, &AdminUnconfirmed{}},
		{"not an admin question", "which roles can escalate", "MATCH (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) RETURN r", fakeCensus{}, nil},
		{"admin of permission sets only", "admin permission sets", "MATCH (ps:PermissionSet) WHERE ps.grants_admin = 1 RETURN ps", fakeCensus{}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			opts := []Option{WithCypherTranslator(fixedCypherTranslator{q: tc.cypher})}
			if c, ok := tc.census.(fakeCensus); ok {
				c.reads = &reads
				opts = append(opts, WithAdminCensus(c))
			}
			_, tr, err := NewService(&fakeRepo{}, opts...).TranslateAndRunCypher(context.Background(), emptyGraph{}, tc.question, 0, 0)
			require.NoError(t, err)
			require.Equal(t, tc.want, tr.AdminUnconfirmed)
			if tc.want == nil {
				require.Zero(t, reads, "a question without the admin filter reads no census")
			}
		})
	}
}

// The note names the census's total and its reasons, the same numbers the
// identity summary reports; it never says they are admin, and an unread
// census is never "none".
func TestAdminUnconfirmed_Note(t *testing.T) {
	note := AdminUnconfirmed{Known: true, AdminCounts: liveCensus}.Note()
	require.Equal(t, "across the estate (not narrowed to this question's filters), the identity census counts 63 AWS roles and users "+
		"whose policies grant admin while their admin is unconfirmed (grant_unresolved 32, scps_unread 31), so they are not counted as admin; "+
		"the admin status of 508 AWS roles and users is not established (not_evaluated 495, policies_unread 13), so they are not counted either", note)

	onlyUnknown := AdminUnconfirmed{Known: true, AdminCounts: AdminCounts{Unknown: map[string]int{"not_evaluated": 1}}}.Note()
	require.Contains(t, onlyUnknown, "across the estate")
	require.Contains(t, onlyUnknown, "the admin status of 1 AWS role or user is not established (not_evaluated 1)")
	require.Empty(t, AdminUnconfirmed{Known: true}.Note())
	require.Empty(t, AdminUnconfirmed{Known: true, AdminCounts: AdminCounts{Unconfirmed: map[string]int{"scps_unread": 0}}}.Note())
	require.Contains(t, AdminUnconfirmed{}.Note(), "could not be read")
}

// POST /api/graph/cypher carries the note MCP run_cypher does: an admin
// filter says how many principals it cannot match, an unread census says so,
// and any other query carries no warnings.
func TestCypherHandler_CarriesUnconfirmedAdminWarning(t *testing.T) {
	post := func(c AdminCensus, q string) []string {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"query": q})
		rec := httptest.NewRecorder()
		NewHandler(NewService(&fakeRepo{}, WithAdminCensus(c)), emptyGraph{}).
			Cypher(rec, httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(string(body))))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var got struct {
			Warnings []string `json:"warnings"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
		return got.Warnings
	}
	require.Equal(t, []string{AdminUnconfirmed{Known: true, AdminCounts: liveCensus}.Note()}, post(fakeCensus{counts: liveCensus}, adminCypher))
	require.Equal(t, []string{AdminUnconfirmed{}.Note()}, post(fakeCensus{err: errors.New("clickhouse down")}, adminCypher),
		"an unread census is a warning, never silence")
	require.Empty(t, post(fakeCensus{}, adminCypher), "no unconfirmed admins: nothing to say")
	reads := 0
	require.Empty(t, post(fakeCensus{counts: liveCensus, reads: &reads}, "MATCH (a:Asset) RETURN a LIMIT 5"))
	require.Zero(t, reads, "a query without the admin filter reads no census")
}

func TestNL_CarriesUnconfirmedAdmins(t *testing.T) {
	svc := NewService(&fakeRepo{}, WithCypherTranslator(scriptedTranslator{tr: CypherTranslation{Cypher: adminCypher}}),
		WithAdminCensus(fakeCensus{counts: liveCensus}))
	rec := postNL(t, NewHandler(svc, emptyGraph{}), "which roles are admin")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var got struct {
		AdminUnconfirmed map[string]any `json:"admin_unconfirmed"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, true, got.AdminUnconfirmed["known"])
	require.Equal(t, float64(63), got.AdminUnconfirmed["unconfirmed"])
	require.Equal(t, map[string]any{"grant_unresolved": float64(32), "scps_unread": float64(31)}, got.AdminUnconfirmed["unconfirmed_by_reason"])
	require.Equal(t, float64(508), got.AdminUnconfirmed["unknown"])
	require.Contains(t, got.AdminUnconfirmed["note"], "63 AWS roles and users whose policies grant admin while their admin is unconfirmed")
}
