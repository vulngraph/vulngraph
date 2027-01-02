package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/cypherlint"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

type assertionsAssets struct {
	contextAssets
	location asset.FixLocation
	err      error
}

func (a assertionsAssets) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	return a.location, a.err
}

type assertionsFindings struct {
	FindingLister
	rows []finding.Finding
	err  error
}

func (f assertionsFindings) List(_ context.Context, flt finding.Filter) ([]finding.Finding, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make([]finding.Finding, 0, len(f.rows))
	for _, r := range f.rows {
		if flt.MustFixOnly && r.MustFixClass != "must_fix" {
			continue
		}
		if flt.MustFixClass == "unknown" && r.MustFixClass != "" {
			continue
		}
		out = append(out, r)
	}
	if flt.Limit > 0 && len(out) > flt.Limit {
		out = out[:flt.Limit]
	}
	return out, nil
}

type assertionsGraph struct {
	role, store, exposure, oidc []map[string]any
	edge, escalation            []map[string]any
	err                         error
}

type assertionsValidatingGraph struct {
	t     *testing.T
	inner assertionsGraph
}

func (g assertionsValidatingGraph) RunCypher(ctx context.Context, q string, n, e int) (explore.Result, error) {
	g.t.Helper()
	validation := cypherlint.Validate(q)
	require.True(g.t, validation.OK, "%s: %+v", q, validation.Errors)
	return g.inner.RunCypher(ctx, q, n, e)
}

func TestCheckAssertionsGraphQueriesMatchSchema(t *testing.T) {
	h := assertionTestHandler()
	h.cypher = assertionsValidatingGraph{t: t, inner: h.cypher.(assertionsGraph)}
	for _, name := range []string{"not_internet_exposed", "not_admin", "no_privilege_escalation", "sensitive_stores_encrypted", "oidc_subject_constrained"} {
		assertionTestRun(t, context.Background(), h, name)
	}
}

func (g assertionsGraph) RunCypher(_ context.Context, q string, _, _ int) (explore.Result, error) {
	if g.err != nil {
		return explore.Result{}, g.err
	}
	var rows []map[string]any
	switch {
	case strings.Contains(q, "ContainsData"):
		rows = g.store
	case strings.Contains(q, "AS subject_condition"):
		if strings.Contains(q, "[f:FederatedAccess]") {
			rows = g.oidc
		}
	case strings.Contains(q, "AS admin_known"):
		if strings.HasPrefix(q, "MATCH (r:IamRole)") {
			rows = g.role
		}
	case strings.Contains(q, "a.public_tier AS public_tier"):
		rows = g.exposure
	case strings.Contains(q, "[:ExposedToInternet]->"):
		rows = g.edge
	case strings.Contains(q, "[:CanEscalateTo]->"):
		rows = g.escalation
	}
	n := len(rows)
	return explore.Result{Rows: rows, ResultRows: &n}, nil
}
func assertionTestHandler() *Handler {
	return &Handler{assets: assertionsAssets{contextAssets: contextAssets{rows: []asset.Asset{{ID: "a", AccountID: "111", Type: "iam_role"}}}, location: asset.FixLocation{Known: true, Winner: &asset.FixWinner{Team: "team"}}}, findings: assertionsFindings{}, cypher: assertionsGraph{role: []map[string]any{{"id": "a", "account_id": "111", "is_admin": 0, "admin_known": 1, "admin_unless_scp": 0, "privesc_count": 0}}, store: []map[string]any{{"id": "a", "encrypted": 1}}, exposure: []map[string]any{{"id": "a", "exposed": 0, "public": 0, "public_tier": 0}}, oidc: []map[string]any{{"id": "a", "account_id": "111", "subject_condition": "repo:org/repo:ref:refs/heads/main"}}}, clusterCoverage: fakeClusterCoverage{}}
}
func assertionTestRun(t *testing.T, ctx context.Context, h *Handler, check string) assertionResult {
	t.Helper()
	v, e := h.checkAssertions(ctx, map[string]any{"assertions": []any{map[string]any{"id": "test", "check": check, "scope": map[string]any{"asset_ids": []any{"a"}}}}})
	require.NoError(t, e)
	out := v.(assertionsResult)
	require.Equal(t, 1, out.Summary.Total)
	require.Equal(t, 1, out.Honesty.Evaluated)
	require.Equal(t, "test", out.Results[0].ID)
	return out.Results[0]
}

func TestCheckAssertionsPassFailUnknown(t *testing.T) {
	for _, check := range assertionChecks {
		t.Run(check, func(t *testing.T) {
			t.Run("pass", func(t *testing.T) {
				require.Equal(t, "pass", assertionTestRun(t, context.Background(), assertionTestHandler(), check).Verdict)
			})
			t.Run("fail", func(t *testing.T) {
				h := assertionTestHandler()
				g := h.cypher.(assertionsGraph)
				switch check {
				case "not_internet_exposed":
					g.exposure[0]["public_tier"] = 1
				case "not_admin":
					g.role[0]["is_admin"] = 1
				case "no_privilege_escalation":
					g.role[0]["privesc_count"] = 2
				case "sensitive_stores_encrypted":
					g.store[0]["encrypted"] = 0
				case "no_kev_findings":
					h.findings = assertionsFindings{rows: []finding.Finding{{ID: "f", ResourceID: "a", KnownExploited: true}}}
				case "no_must_fix_findings":
					h.findings = assertionsFindings{rows: []finding.Finding{{ID: "f", ResourceID: "a", MustFixClass: "must_fix"}}}
				case "has_declared_owner":
					a := h.assets.(assertionsAssets)
					a.location.Winner = nil
					h.assets = a
				case "oidc_subject_constrained":
					g.oidc[0]["subject_condition"] = "repo:org/repo:*"
				}
				h.cypher = g
				require.Equal(t, "fail", assertionTestRun(t, context.Background(), h, check).Verdict)
			})
			t.Run("unknown", func(t *testing.T) {
				h := assertionTestHandler()
				g := h.cypher.(assertionsGraph)
				switch check {
				case "not_internet_exposed":
					h.clusterCoverage = fakeClusterCoverage{report: asset.ClusterCoverageReport{Clusters: []asset.ClusterCoverage{{ClusterID: "eks", AccountID: "111", State: asset.ClusterNoConnector}}}}
				case "not_admin":
					g.role[0]["admin_known"] = 0
					g.role[0]["admin_unless_scp"] = 1
				case "no_privilege_escalation":
					g.role[0]["admin_known"] = 0
				case "sensitive_stores_encrypted":
					g.store[0]["encrypted"] = 2
				case "no_kev_findings", "no_must_fix_findings":
					h.findings = assertionsFindings{err: errors.New("offline")}
				case "has_declared_owner":
					a := h.assets.(assertionsAssets)
					a.err = errors.New("offline")
					h.assets = a
				case "oidc_subject_constrained":
					g.err = errors.New("offline")
				}
				h.cypher = g
				res := assertionTestRun(t, context.Background(), h, check)
				require.Equal(t, "unknown", res.Verdict)
				if check == "not_internet_exposed" {
					require.NotEmpty(t, res.CoverageGaps)
				}
			})
		})
	}
}
func TestCheckAssertionsEmptyScopeAndInvalid(t *testing.T) {
	for _, check := range assertionChecks {
		t.Run(check, func(t *testing.T) {
			h := assertionTestHandler()
			v, e := h.checkAssertions(context.Background(), map[string]any{"assertions": []any{map[string]any{"check": check, "scope": map[string]any{"asset_ids": []any{"missing"}}}}})
			require.NoError(t, e)
			o := v.(assertionsResult)
			require.Equal(t, "unknown", o.Results[0].Verdict)
			require.Contains(t, o.Results[0].Reason, "scope matched 0 assets")
			require.Equal(t, 1, o.Summary.Unknown)
			b, e := json.Marshal(o)
			require.NoError(t, e)
			require.True(t, strings.HasPrefix(string(b), `{"honesty":`))
		})
	}
	h := assertionTestHandler()
	_, e := h.checkAssertions(context.Background(), map[string]any{"assertions": []any{map[string]any{"check": "bad", "scope": map[string]any{"asset_ids": []any{"a"}}}}})
	require.ErrorIs(t, e, errInvalidParams)
	for _, check := range assertionChecks {
		require.Contains(t, e.Error(), check)
	}
}
func TestCheckAssertionsCoverageAndScope(t *testing.T) {
	h := assertionTestHandler()
	g := h.cypher.(assertionsGraph)
	g.exposure[0]["public"] = 1
	h.cypher = g
	h.clusterCoverage = fakeClusterCoverage{report: asset.ClusterCoverageReport{Clusters: []asset.ClusterCoverage{{ClusterID: "eks", AccountID: "111", State: asset.ClusterNoConnector}, {ClusterID: "hidden", AccountID: "222", State: asset.ClusterNoConnector}}}}
	r := assertionTestRun(t, context.Background(), h, "not_internet_exposed")
	require.Equal(t, "fail", r.Verdict)
	require.Equal(t, []string{"uncovered Kubernetes cluster: eks"}, r.CoverageGaps)
	sc, ok := estatescope.New([]string{"111"})
	require.True(t, ok)
	r = assertionTestRun(t, estatescope.With(context.Background(), sc), h, "has_declared_owner")
	require.Equal(t, "unknown", r.Verdict)
	require.Contains(t, r.Reason, "withheld")
	h = assertionTestHandler()
	h.cypher = nil
	require.Equal(t, "unknown", assertionTestRun(t, context.Background(), h, "not_admin").Verdict)
}

func TestCheckAssertionsGraphEdgesAndMissingData(t *testing.T) {
	h := assertionTestHandler()
	g := h.cypher.(assertionsGraph)
	g.edge = []map[string]any{{"id": "a"}}
	g.escalation = []map[string]any{{"id": "a", "account_id": "111"}}
	h.cypher = g
	require.Equal(t, "fail", assertionTestRun(t, context.Background(), h, "not_internet_exposed").Verdict)
	require.Equal(t, "fail", assertionTestRun(t, context.Background(), h, "no_privilege_escalation").Verdict)

	h = assertionTestHandler()
	g = h.cypher.(assertionsGraph)
	g.exposure = nil
	g.role = nil
	h.cypher = g
	require.Equal(t, "unknown", assertionTestRun(t, context.Background(), h, "not_internet_exposed").Verdict)
	require.Equal(t, "unknown", assertionTestRun(t, context.Background(), h, "not_admin").Verdict)

	h = assertionTestHandler()
	h.clusterCoverage = nil
	require.NotEmpty(t, assertionTestRun(t, context.Background(), h, "not_internet_exposed").CoverageGaps)

	h = assertionTestHandler()
	h.assets = nil
	v, err := h.checkAssertions(context.Background(), map[string]any{"assertions": []any{map[string]any{"check": "not_admin", "scope": map[string]any{"asset_ids": []any{"a"}}}}})
	require.NoError(t, err)
	require.Equal(t, "unknown", v.(assertionsResult).Results[0].Verdict)
}

func TestAccountAssertionsKeepUnknownsAndFailures(t *testing.T) {
	run := func(h *Handler, check string) assertionResult {
		t.Helper()
		v, err := h.checkAssertions(context.Background(), map[string]any{"assertions": []any{map[string]any{"check": check, "scope": map[string]any{"account_id": "111"}}}})
		require.NoError(t, err)
		return v.(assertionsResult).Results[0]
	}
	h := assertionTestHandler()
	g := h.cypher.(assertionsGraph)
	g.role[0]["is_admin"] = 1
	g.role[0]["admin_unless_scp"] = 1
	h.cypher = g
	require.Equal(t, "unknown", run(h, "not_admin").Verdict)
	require.Equal(t, "unknown", run(h, "no_privilege_escalation").Verdict)
	g.role[0]["admin_unless_scp"] = 0
	h.cypher = g
	require.Equal(t, "fail", run(h, "not_admin").Verdict)
	g.store[0]["encrypted"] = 2
	h.cypher = g
	require.Equal(t, "unknown", run(h, "sensitive_stores_encrypted").Verdict)
	g.store[0]["encrypted"] = 0
	h.cypher = g
	require.Equal(t, "fail", run(h, "sensitive_stores_encrypted").Verdict)
	h.cypher = nil
	require.Equal(t, "unknown", run(h, "not_admin").Verdict)
	require.Equal(t, "unknown", run(h, "not_internet_exposed").Verdict)

	h = assertionTestHandler()
	h.clusterCoverage = fakeClusterCoverage{report: asset.ClusterCoverageReport{Clusters: []asset.ClusterCoverage{{ClusterID: "c", AccountID: "111", State: asset.ClusterNoConnector}}}}
	require.Equal(t, "unknown", run(h, "not_internet_exposed").Verdict)
	g = h.cypher.(assertionsGraph)
	g.edge = []map[string]any{{"id": "a"}}
	h.cypher = g
	r := run(h, "not_internet_exposed")
	require.Equal(t, "fail", r.Verdict)
	require.Contains(t, r.CoverageGaps, "uncovered Kubernetes cluster: c")

	h = assertionTestHandler()
	h.findings = assertionsFindings{rows: []finding.Finding{{ID: "f", ResourceID: "a"}}}
	require.Equal(t, "unknown", run(h, "no_must_fix_findings").Verdict)

	h = assertionTestHandler()
	many := make([]finding.Finding, 150)
	for i := range many {
		many[i] = finding.Finding{ID: "routine", ResourceID: "a", MustFixClass: "routine"}
	}
	many = append(many, finding.Finding{ID: "urgent-1", ResourceID: "a", MustFixClass: "must_fix", ResolvedAt: time.Unix(0, 0).UTC()})
	h.findings = assertionsFindings{rows: many}
	mf := run(h, "no_must_fix_findings")
	require.Equal(t, "fail", mf.Verdict)
	require.Equal(t, []string{"urgent-1"}, mf.Evidence)

	h = assertionTestHandler()
	g = h.cypher.(assertionsGraph)
	g.role = make([]map[string]any, 200)
	for i := range g.role {
		g.role[i] = map[string]any{"id": "role", "account_id": "111", "is_admin": 0, "admin_known": 1, "admin_unless_scp": 0, "privesc_count": 0}
	}
	h.cypher = g
	require.Equal(t, "unknown", run(h, "not_admin").Verdict)
	g.role[0]["is_admin"] = 1
	h.cypher = g
	require.Equal(t, "fail", run(h, "not_admin").Verdict)

	require.True(t, isPureAccountScope(contextScope{AccountID: "111"}))
	require.False(t, isPureAccountScope(contextScope{AccountID: "111", Paths: []string{"src"}}))
	require.False(t, isPureAccountScope(contextScope{AccountID: "111", Tag: "x=y"}))
}

type assertionConnectors struct {
	rows     []connector.Connector
	accounts map[string]string
	listErr  error
	mapErr   error
}

func (c assertionConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return c.rows, c.listErr
}
func (c assertionConnectors) AccountsByConnector(context.Context) (map[string]string, error) {
	return c.accounts, c.mapErr
}
func (assertionConnectors) AllScopeReads(context.Context) (map[string]connector.ScopeReads, error) {
	return nil, nil
}

type assertionMappedConnectors struct{ assertionConnectors }

func (c assertionMappedConnectors) AssertionAccountsByConnector(context.Context) (map[string]string, error) {
	return c.accounts, c.mapErr
}

func TestCheckAssertionsConnectorHealth(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-48 * time.Hour)
	recent := now.Add(-time.Minute)
	healthy := connector.Connector{ID: "connector-a", Name: "private-name", Type: connector.Type("aws"), Enabled: true, LastSuccessAt: &recent}
	for _, tc := range []struct {
		name string
		edit func(*connector.Connector)
		gap  string
	}{
		{"stale", func(c *connector.Connector) { c.LastSuccessAt = &old }, "stale"},
		{"partial", func(c *connector.Connector) { c.SyncError = "unread scope" }, "partial"},
		{"error", func(c *connector.Connector) { c.SyncStatus = connector.SyncError }, "error"},
		{"never succeeded", func(c *connector.Connector) { c.LastSuccessAt = nil; c.CreatedAt = now }, "never succeeded"},
		{"excluded region", func(c *connector.Connector) { c.ExcludedRegions = []string{"region-a"} }, "excluded regions"},
		{"unreachable region", func(c *connector.Connector) { c.UnreachableRegions = []string{"region-a"} }, "unreachable regions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := healthy
			tc.edit(&c)
			for _, check := range assertionChecks {
				h := assertionTestHandler()
				h.connectors = assertionConnectors{rows: []connector.Connector{c}, accounts: map[string]string{c.ID: "111"}}
				r := assertionTestRun(t, context.Background(), h, check)
				if check == "has_declared_owner" {
					require.Equal(t, "pass", r.Verdict)
					continue
				}
				require.Equal(t, "unknown", r.Verdict, check)
				require.Contains(t, r.Reason, "connector health")
				require.Contains(t, strings.Join(r.CoverageGaps, "; "), tc.gap)
			}
		})
	}

	t.Run("account scope and confirmed failure", func(t *testing.T) {
		c := healthy
		c.LastSuccessAt = &old
		h := assertionTestHandler()
		h.connectors = assertionConnectors{rows: []connector.Connector{c}, accounts: map[string]string{c.ID: "111"}}
		run := func(check string) assertionsResult {
			v, err := h.checkAssertions(context.Background(), map[string]any{"assertions": []any{map[string]any{"check": check, "scope": map[string]any{"account_id": "111"}}}})
			require.NoError(t, err)
			return v.(assertionsResult)
		}
		out := run("not_admin")
		require.Equal(t, "unknown", out.Results[0].Verdict)
		require.Equal(t, 1, out.Summary.Unknown)
		g := h.cypher.(assertionsGraph)
		g.role[0]["is_admin"] = 1
		h.cypher = g
		out = run("not_admin")
		require.Equal(t, "fail", out.Results[0].Verdict)
		require.Equal(t, 1, out.Summary.Fail)
	})

	t.Run("healthy, disabled, other account and scoped credentials", func(t *testing.T) {
		other := healthy
		other.ID, other.Name, other.LastSuccessAt = "connector-b", "other-private-name", &old
		disabled := healthy
		disabled.ID, disabled.Enabled, disabled.LastSuccessAt = "connector-c", false, &old
		h := assertionTestHandler()
		h.connectors = assertionConnectors{rows: []connector.Connector{healthy, other, disabled}, accounts: map[string]string{healthy.ID: "111", other.ID: "222", disabled.ID: "111"}}
		sc, ok := estatescope.New([]string{"111"})
		require.True(t, ok)
		ctx := estatescope.With(context.Background(), sc)
		require.Equal(t, "pass", assertionTestRun(t, ctx, h, "not_admin").Verdict)
		other.ID = healthy.ID
		h.connectors = assertionConnectors{rows: []connector.Connector{other}, accounts: map[string]string{other.ID: "111"}}
		r := assertionTestRun(t, ctx, h, "not_admin")
		require.Equal(t, "unknown", r.Verdict)
		require.NotContains(t, strings.Join(r.CoverageGaps, "; "), "private-name")
		require.NotContains(t, strings.Join(r.CoverageGaps, "; "), "connector-a")
	})

	t.Run("unavailable reads and unmapped AWS connector", func(t *testing.T) {
		for _, c := range []assertionConnectors{
			{listErr: errors.New("offline")},
			{mapErr: errors.New("offline")},
			{rows: []connector.Connector{healthy}},
		} {
			h := assertionTestHandler()
			h.connectors = c
			r := assertionTestRun(t, context.Background(), h, "no_kev_findings")
			require.Equal(t, "unknown", r.Verdict)
			require.NotEmpty(t, r.CoverageGaps)
		}
	})

	t.Run("unmapped connector does not poison covered account or leak provider to scoped caller", func(t *testing.T) {
		unmapped := healthy
		unmapped.ID = "connector-unmapped"
		sc, ok := estatescope.New([]string{"111"})
		require.True(t, ok)
		ctx := estatescope.With(context.Background(), sc)

		// Covered account passes even when another connector is unmapped.
		h := assertionTestHandler()
		h.connectors = assertionConnectors{rows: []connector.Connector{healthy, unmapped}, accounts: map[string]string{healthy.ID: "111"}}
		require.Equal(t, "pass", assertionTestRun(t, ctx, h, "no_kev_findings").Verdict)

		// Uncovered account with an unmapped connector gets a generic gap for scoped callers (no provider leak).
		h = assertionTestHandler()
		h.connectors = assertionConnectors{rows: []connector.Connector{unmapped}}
		r := assertionTestRun(t, ctx, h, "no_kev_findings")
		require.Equal(t, "unknown", r.Verdict)
		require.Equal(t, []string{"connector coverage could not be fully established"}, r.CoverageGaps)
		require.NotContains(t, strings.Join(r.CoverageGaps, "; "), "aws")

		// Account whose only connector is disabled returns unknown rather than pass.
		disabledOnly := healthy
		disabledOnly.Enabled = false
		h = assertionTestHandler()
		h.connectors = assertionConnectors{rows: []connector.Connector{disabledOnly}, accounts: map[string]string{disabledOnly.ID: "111"}}
		r = assertionTestRun(t, context.Background(), h, "no_kev_findings")
		require.Equal(t, "unknown", r.Verdict)
		require.Contains(t, strings.Join(r.CoverageGaps, "; "), "no enabled connector covers account 111")
	})

	t.Run("mapped project and subscription", func(t *testing.T) {
		for _, typ := range []connector.Type{connector.TypeGCP, connector.TypeAzure} {
			c := healthy
			c.Type, c.LastSuccessAt = typ, &old
			h := assertionTestHandler()
			h.connectors = assertionMappedConnectors{assertionConnectors{rows: []connector.Connector{c}, accounts: map[string]string{c.ID: "111"}}}
			r := assertionTestRun(t, context.Background(), h, "no_kev_findings")
			require.Equal(t, "unknown", r.Verdict)
			require.Contains(t, strings.Join(r.CoverageGaps, "; "), string(typ))
		}
	})
}
