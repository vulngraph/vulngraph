package finding

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func getPackageFindings(t *testing.T, svc *PackageRollupService, query string, scope []string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/assets/image%2Fsha256%3Aaaa/package-findings"+query, nil)
	req.SetPathValue("id", "image/sha256:aaa")
	if scope != nil {
		s, _ := estatescope.New(scope)
		req = req.WithContext(estatescope.With(req.Context(), s))
	}
	rec := httptest.NewRecorder()
	NewPackageRollupHandler(svc).PackageFindings(rec, req)
	return rec
}

func TestPackageFindingsHandler_Shape(t *testing.T) {
	pkgs, repo := rollupFixture()
	rec := getPackageFindings(t, NewPackageRollupService(pkgs, repo), "?top=2", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var body PackageRollupResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, 14, body.Total)
	require.Equal(t, 3, body.KnownExploited)
	require.Equal(t, 92, body.MaxScore)
	require.Equal(t, "page", body.MaxScoreBand)
	require.Equal(t, map[string]int{"critical": 2, "high": 12}, body.BySeverity)
	require.False(t, body.CountAtLeast)
	require.Equal(t, 2, repo.gotTop)
	require.Len(t, body.Top, 2)
	require.Equal(t, packageRollupEntry{
		ID: "f1", Title: "CVE-2026-0001", PackageID: "pkg:deb/d/openssl@3.0.1", Package: "openssl", Version: "3.0.1",
		FixedVersion: "3.0.9", Severity: "critical", Score: 92, ScoreBand: "page", KnownExploited: true,
	}, body.Top[0])
}

func TestPackageFindingsHandler_NoPackagesIsEmptyListsAndAtLeast(t *testing.T) {
	pkgs, repo := rollupFixture()
	pkgs.pkgs = asset.InstalledPackages{Type: "container_image"}
	rec := getPackageFindings(t, NewPackageRollupService(pkgs, repo), "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	require.JSONEq(t, `[]`, string(raw["top"]))
	require.JSONEq(t, `{}`, string(raw["by_severity"]))
	require.JSONEq(t, `true`, string(raw["count_at_least"]), "zero over an unobserved inventory is not a clean bill")
	require.JSONEq(t, `false`, string(raw["inventory_known"]))
}

func TestPackageFindingsHandler_Errors(t *testing.T) {
	for name, tc := range map[string]struct {
		err    error
		query  string
		status int
	}{
		"unknown asset":    {err: asset.ErrNotFound, status: http.StatusNotFound},
		"no package list":  {err: asset.ErrNoPackages, status: http.StatusBadRequest},
		"read failure":     {err: errors.New("clickhouse down"), status: http.StatusServiceUnavailable},
		"top not a number": {query: "?top=abc", status: http.StatusBadRequest},
		"top not positive": {query: "?top=0", status: http.StatusBadRequest},
		"valid top":        {query: "?top=3", status: http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			pkgs, repo := rollupFixture()
			pkgs.err = tc.err
			rec := getPackageFindings(t, NewPackageRollupService(pkgs, repo), tc.query, nil)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			if tc.status == http.StatusServiceUnavailable {
				require.NotContains(t, rec.Body.String(), `"total"`, "a failed read is never a zero count")
				require.NotContains(t, rec.Body.String(), "clickhouse down")
			}
		})
	}
}

func TestPackageFindingsHandler_Scope(t *testing.T) {
	pkgs, repo := rollupFixture()
	svc := NewPackageRollupService(pkgs, repo)

	rec := getPackageFindings(t, svc, "", []string{"111122223333"})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, []string{"111122223333"}, pkgs.gotFilter.AccountIn)

	rec = getPackageFindings(t, svc, "", []string{"999900001111"})
	require.Equal(t, http.StatusNotFound, rec.Code, "an image of another account reads like an absent one")

	// A scope of no accounts must not turn into no scope.
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.SetPathValue("id", "image/sha256:aaa")
	req = req.WithContext(estatescope.With(context.Background(), estatescope.Scope{}))
	rec = httptest.NewRecorder()
	NewPackageRollupHandler(svc).PackageFindings(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestPackageFindingsHandler_ReasonsAndSuppressionStanding(t *testing.T) {
	pkgs, repo := rollupFixture()
	pkgs.pkgs.Type, pkgs.pkgs.CVEMatchable = "ec2_instance", false
	svc := NewPackageRollupService(pkgs, repo).WithSuppressions(rollupSuppressions{active: map[string]struct{}{"f1": {}}})
	rec := getPackageFindings(t, svc, "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var body PackageRollupResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.False(t, body.CVEMatchable)
	require.True(t, body.CountAtLeast)
	require.Equal(t, []string{BoundCVENotMatchable}, body.LowerBoundReasons)
	require.Equal(t, 1, body.TopSuppressedCount)
	require.True(t, body.Top[0].SuppressionKnown)
	require.True(t, body.Top[0].IsSuppressed)
	require.False(t, body.Top[1].IsSuppressed)

	rec = getPackageFindings(t, NewPackageRollupService(pkgs, repo), "", nil)
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.False(t, body.Top[0].SuppressionKnown, "no standing source: unmeasured, not 'not suppressed'")
}

type kevFeedStub struct {
	known  bool
	reason string
}

func (k kevFeedStub) KEVKnown(context.Context) (bool, string, *time.Time) {
	return k.known, k.reason, nil
}

// A never-enriched top finding scores 0, which ranks it last: score_known
// false says the 0 is no score, not the lowest risk.
func TestPackageFindingsHandler_UnscoredTopFindingSaysSo(t *testing.T) {
	pkgs, repo := rollupFixture()
	f1 := repo.rows["f1"]
	f1.EnrichedAt = time.Now()
	repo.rows["f1"] = f1
	rec := getPackageFindings(t, NewPackageRollupService(pkgs, repo), "", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var body PackageRollupResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.True(t, body.Top[0].ScoreKnown)
	require.False(t, body.Top[1].ScoreKnown, "f2 was never enriched")
}

// A failed suppression lookup leaves top_suppressed_count at 0: only
// suppressed_known says whether that 0 was measured.
func TestPackageFindingsHandler_SuppressedCountKnownness(t *testing.T) {
	pkgs, repo := rollupFixture()
	for name, tc := range map[string]struct {
		svc   *PackageRollupService
		known bool
	}{
		"read":          {svc: NewPackageRollupService(pkgs, repo).WithSuppressions(rollupSuppressions{}), known: true},
		"lookup failed": {svc: NewPackageRollupService(pkgs, repo).WithSuppressions(rollupSuppressions{err: errors.New("pg down")})},
		"not wired":     {svc: NewPackageRollupService(pkgs, repo)},
	} {
		t.Run(name, func(t *testing.T) {
			var body PackageRollupResponse
			require.NoError(t, json.Unmarshal(getPackageFindings(t, tc.svc, "", nil).Body.Bytes(), &body))
			require.Equal(t, 0, body.TopSuppressedCount)
			require.Equal(t, tc.known, body.SuppressedKnown)
		})
	}
}

// The KEV count and flags come from the CISA catalog: with the feed off,
// never fetched or unread, their 0 and false are not "none known exploited".
func TestPackageFindingsHandler_KEVKnownness(t *testing.T) {
	pkgs, repo := rollupFixture()
	for name, tc := range map[string]struct {
		svc    *PackageRollupService
		known  bool
		reason string
	}{
		"fetched":       {svc: NewPackageRollupService(pkgs, repo).WithKEVFeed(kevFeedStub{known: true}), known: true},
		"feed disabled": {svc: NewPackageRollupService(pkgs, repo).WithKEVFeed(kevFeedStub{reason: "kev_feed_disabled"}), reason: "kev_feed_disabled"},
		"not wired":     {svc: NewPackageRollupService(pkgs, repo), reason: KEVStateNotWired},
	} {
		t.Run(name, func(t *testing.T) {
			var raw map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(getPackageFindings(t, tc.svc, "", nil).Body.Bytes(), &raw))
			var known bool
			require.NoError(t, json.Unmarshal(raw["kev_known"], &known))
			require.Equal(t, tc.known, known)
			if tc.reason == "" {
				require.NotContains(t, raw, "kev_unknown_reason")
				return
			}
			require.JSONEq(t, `"`+tc.reason+`"`, string(raw["kev_unknown_reason"]))
		})
	}
}
