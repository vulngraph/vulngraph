package graphstore

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// scopeFixture is two AWS accounts joined by a cross-account role
// assumption, a repo (no account) deploying into the first, a package and
// the internet sentinel.
func scopeFixture() ([]asset.Asset, []asset.Edge) {
	assets := []asset.Asset{
		{ID: "lb-a", Name: "web", Type: "load_balancer", Provider: "aws", AccountID: "111"},
		{ID: "role-a", Name: "app", Type: "iam_role", Provider: "aws", AccountID: "111"},
		{ID: "role-b", Name: "admin", Type: "iam_role", Provider: "aws", AccountID: "222"},
		{ID: "ec2-b", Name: "db", Type: "ec2_instance", Provider: "aws", AccountID: "222"},
		{ID: "repo-1", Name: "org/api", Type: "github_repo", Provider: "github"},
		{ID: "pkg-1", Name: "log4j", Type: "package", Metadata: map[string]string{"ecosystem": "maven", "version": "2.14"}},
	}
	edges := []asset.Edge{
		{SrcID: "lb-a", SrcType: "load_balancer", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet"},
		{SrcID: "lb-a", SrcType: "load_balancer", DstID: "role-a", DstType: "iam_role", EdgeType: "has_role"},
		{SrcID: "role-a", SrcType: "iam_role", DstID: "role-b", DstType: "iam_role", EdgeType: "can_assume"},
		{SrcID: "ec2-b", SrcType: "ec2_instance", DstID: "role-b", DstType: "iam_role", EdgeType: "has_role"},
		{SrcID: "repo-1", SrcType: "github_repo", DstID: "lb-a", DstType: "load_balancer", EdgeType: "deploys_to"},
	}
	return assets, edges
}

// A read limited to account 111 sees that account's nodes, the internet
// sentinel and shared reference data, and nothing of account 222 or the
// unaccounted repo: not by label scan, not by id, not over an edge.
func TestNativeScopedReadsSeeOnlyTheirAccounts(t *testing.T) {
	assets, edges := scopeFixture()
	eng, err := openNative(1024, 0)
	require.NoError(t, err)
	loadEngine(t, eng, assets, edges, nil)
	rows := func(ctx context.Context, q string) []string {
		var out []string
		err := eng.ReadCypher(ctx, 10*time.Second, func(gq GraphQuerier) error {
			res, err := gq.QueryUntrusted(q, cypherResultBudget)
			if err != nil {
				return err
			}
			defer res.Close()
			for res.HasNext() {
				row, err := res.Next()
				if err != nil {
					return err
				}
				out = append(out, rowText(row))
			}
			return nil
		})
		require.NoError(t, err, q)
		sort.Strings(out)
		return out
	}
	s111, _ := estatescope.New([]string{"111"})
	scoped := estatescope.With(context.Background(), s111)
	all := context.Background()

	for _, c := range []struct {
		q           string
		all, scoped []string
	}{
		{"MATCH (n:IamRole) RETURN n.id", []string{`"role-a"`, `"role-b"`}, []string{`"role-a"`}},
		{"MATCH (n:IamRole {id: 'role-b'}) RETURN n.id", []string{`"role-b"`}, nil},
		{"MATCH (:Asset {id: 'lb-a'})-[:HasRole]->(:IamRole)-[:CanAssume*1..3]->(r) RETURN r.id", []string{`"role-b"`}, nil},
		{"MATCH (a:Asset)-[:ExposedToInternet]->(i) RETURN a.id, i.id", []string{`"lb-a" | "internet"`}, []string{`"lb-a" | "internet"`}},
		{"MATCH (r:Repo) RETURN r.id", []string{`"repo-1"`}, nil},
		{"MATCH (n:Asset) WHERE n.account_id = '222' RETURN count(n)", []string{"1"}, []string{"0"}},
		// Packages exist because some asset runs them: hidden, or the
		// listing would show the software of every account.
		{"MATCH (n) WHERE n.ecosystem IS NOT NULL RETURN count(n)", []string{"1"}, []string{"0"}},
	} {
		assert.Equal(t, c.all, rows(all, c.q), "whole estate: %s", c.q)
		assert.Equal(t, c.scoped, rows(scoped, c.q), "account 111: %s", c.q)
	}

	s222, _ := estatescope.New([]string{"222"})
	assert.Equal(t, []string{`"ec2-b"`}, rows(estatescope.With(context.Background(), s222), "MATCH (n:Asset) WHERE n.id <> 'internet' RETURN n.id"),
		"a second scope on the same snapshot gets its own visibility")
}

// Every route on the worker's RPC listener runs under the scope the serve
// pod sent; a header that names no account is refused, never read as the
// whole estate.
func TestApplyRPCScope(t *testing.T) {
	var got estatescope.Scope
	var scoped bool
	var applied string
	h := applyRPCScope(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, scoped = estatescope.From(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	call := func(header ...string) int {
		req := httptest.NewRequest(http.MethodPost, "/internal/graph/cypher", nil)
		for _, v := range header {
			req.Header.Add(explore.EngineRPCScopeHeader, v)
		}
		rec := httptest.NewRecorder()
		scoped = false
		h.ServeHTTP(rec, req)
		applied = rec.Header().Get(explore.EngineRPCScopeAppliedHeader)
		return rec.Code
	}
	assert.Equal(t, http.StatusOK, call())
	assert.False(t, scoped)
	assert.Empty(t, applied)
	assert.Equal(t, http.StatusOK, call(`["111","222"]`))
	assert.True(t, scoped)
	assert.Equal(t, []string{"111", "222"}, got.Accounts())
	assert.Equal(t, `["111","222"]`, applied, "the worker echoes the accounts it applied")
	for _, bad := range [][]string{{`[]`}, {`[""]`}, {`not json`}, {`"111"`}, {`["111"]`, `["222"]`}} {
		assert.Equal(t, http.StatusBadRequest, call(bad...), "%q", bad)
	}
}

// The retained blast adjacency is not scope-aware, so a scoped count is
// refused rather than walked over the whole estate.
func TestBlastRadiusCountRefusesAScopedRead(t *testing.T) {
	s, _ := estatescope.New([]string{"111"})
	_, err := (&Service{}).BlastRadiusCount(estatescope.With(context.Background(), s), "lb-a", 2)
	require.ErrorIs(t, err, ErrScopeUnsupported)
}
