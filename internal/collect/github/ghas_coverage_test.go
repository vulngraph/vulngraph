package github

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadFromSkip(t *testing.T) {
	for _, tc := range []struct {
		skip      ghasSkip
		state     string
		reasonHas string
		transient bool
	}{
		{skipNone, alertsRead, "", false},
		{skipNotEnabled, alertsRead, "", false},
		{skipUnlicensed, alertsNotEnabled, "not licensed", false},
		{skipPermission, alertsUnknown, "lacks Secret scanning alerts: read", false},
		{skipRateLimit, alertsUnknown, "rate limits", true},
		{skipOther, alertsUnknown, "failed", false},
	} {
		got := readFromSkip(tc.skip, kindSecretScanning)
		require.Equal(t, tc.state, got.state, tc.skip)
		require.Equal(t, tc.transient, got.transient, tc.skip)
		if tc.reasonHas == "" {
			require.Empty(t, got.reason)
		} else {
			require.Contains(t, got.reason, tc.reasonHas)
		}
	}
}

// A repository whose alerts the App may not read is unknown with the missing
// permission named, never read: its open alert count would otherwise read as
// everything there is.
func TestAlertCoverage_MissingPermissionIsUnknownPerRepo(t *testing.T) {
	srv, _ := ghasAPI(t, http.StatusForbidden, permissionDenied, "security_events=read")
	repos := ghasTestRepos()
	_, _, _, cov := newTestCollector(srv).collectGHASCovered(t.Context(), srv.URL, "tok-coverage-denied", repos)

	live := cov.metadata(repos[0], nil, nil)
	require.Equal(t, alertsUnknown, live[metaCodeScanningAlerts])
	require.Equal(t, "the GitHub App lacks Code scanning alerts: read", live[metaCodeScanningAlertsReason])
	require.Equal(t, alertsUnknown, live[metaSecretScanningAlerts])
	require.Equal(t, "the GitHub App lacks Secret scanning alerts: read", live[metaSecretScanningAlertsReason])

	archived := cov.metadata(repos[2], nil, nil)
	require.Equal(t, alertsUnknown, archived[metaCodeScanningAlerts])
	require.Contains(t, archived[metaCodeScanningAlertsReason], "archived")
	require.Equal(t, alertsUnknown, archived[metaSecretScanningAlerts], "a leaked credential outlives archival, so its secrets are read")

	stored := map[string]string{metaSecretScanningAlerts: alertsRead}
	require.Equal(t, alertsUnknown, cov.metadata(repos[0], nil, stored)[metaSecretScanningAlerts],
		"a missing permission is the repository's standing now, not a sweep's budget: it replaces a stored read")
}

// The org listing and the per-repo fallback give the same answer for the same
// repository: a listing that answered is read whether or not the feature is on,
// and the repository's own setting says when secret scanning is off.
func TestAlertCoverage_BothPathsAgree(t *testing.T) {
	repos := ghasTestRepos()
	off := map[string]string{metaSecretScanning: settingDisabled}
	on := map[string]string{metaSecretScanning: settingEnabled}

	orgSrv, _ := ghasAPI(t, http.StatusOK, `[]`, "")
	_, _, _, orgCov := newTestCollector(orgSrv).collectGHASCovered(t.Context(), orgSrv.URL, "tok-coverage-org", repos)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("GET /repos/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	repoSrv := httptest.NewServer(mux)
	t.Cleanup(repoSrv.Close)
	_, _, _, repoCov := newTestCollector(repoSrv).collectGHASCovered(t.Context(), repoSrv.URL, "tok-coverage-repo", repos)

	for _, settings := range []map[string]string{off, on, nil} {
		for _, r := range repos {
			require.Equal(t, orgCov.metadata(r, settings, nil), repoCov.metadata(r, settings, nil), r.FullName)
		}
	}
	require.Equal(t, alertsRead, orgCov.metadata(repos[0], on, nil)[metaSecretScanningAlerts])
	require.Equal(t, alertsNotEnabled, orgCov.metadata(repos[0], off, nil)[metaSecretScanningAlerts])
	require.Equal(t, alertsRead, orgCov.metadata(repos[0], nil, nil)[metaCodeScanningAlerts])
}

// Where the org listings are not served, each repository's own answer is
// recorded.
func TestAlertCoverage_PerRepoFallbackRecordsEachRepo(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("GET /repos/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/secret-scanning/") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, permissionDenied)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	repos := ghasTestRepos()
	_, _, _, cov := newTestCollector(srv).collectGHASCovered(t.Context(), srv.URL, "tok-coverage-fallback", repos)
	for _, r := range repos {
		got := cov.metadata(r, nil, nil)
		require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts], r.FullName)
		require.Equal(t, "the GitHub App lacks Secret scanning alerts: read", got[metaSecretScanningAlertsReason], r.FullName)
	}
}

// An org listing that answered covers every repository in the org.
func TestAlertCoverage_AnsweredListingIsRead(t *testing.T) {
	srv, _ := ghasAPI(t, http.StatusOK, `[]`, "")
	repos := ghasTestRepos()
	_, _, _, cov := newTestCollector(srv).collectGHASCovered(t.Context(), srv.URL, "tok-coverage-read", repos)

	live := cov.metadata(repos[0], nil, nil)
	require.Equal(t, alertsRead, live[metaCodeScanningAlerts])
	require.NotContains(t, live, metaCodeScanningAlertsReason)
	require.Equal(t, alertsRead, live[metaSecretScanningAlerts])
	require.Equal(t, alertsUnknown, cov.metadata(repos[2], nil, nil)[metaCodeScanningAlerts], "an archived repo's code scanning is not read")
	require.Equal(t, alertsRead, cov.metadata(repos[2], nil, nil)[metaSecretScanningAlerts])
}

// A sweep a rate limit cut, or that never reached a repository, keeps the
// stored coverage: it says nothing about the repository, and rewriting it would
// churn the asset (and its graph load) on every sweep the budget runs short.
func TestAlertCoverage_TransientAnswerKeepsTheStoredCoverage(t *testing.T) {
	r := repo{FullName: "org/r"}
	stored := map[string]string{metaCodeScanningAlerts: alertsRead, metaSecretScanningAlerts: alertsUnknown,
		metaSecretScanningAlertsReason: "the GitHub App lacks Secret scanning alerts: read"}

	cut := newAlertCoverage()
	cut.set(r.FullName, kindCodeScanning, readFromSkip(skipRateLimit, kindCodeScanning))
	got := cut.metadata(r, nil, stored)
	require.Equal(t, alertsRead, got[metaCodeScanningAlerts], "a rate-limited sweep keeps the stored read")
	require.NotContains(t, got, metaCodeScanningAlertsReason)
	require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts], "a repository the sweep never reached keeps its stored answer")
	require.Equal(t, stored[metaSecretScanningAlertsReason], got[metaSecretScanningAlertsReason])

	fresh := newAlertCoverage().metadata(r, nil, nil)
	require.Equal(t, alertsUnknown, fresh[metaCodeScanningAlerts], "nothing stored and nothing read is unknown, never read")
	require.Equal(t, "not read", fresh[metaCodeScanningAlertsReason])

	failed := newAlertCoverage()
	failed.set(r.FullName, kindCodeScanning, readFromSkip(skipOther, kindCodeScanning))
	require.Equal(t, alertsUnknown, failed.metadata(r, nil, stored)[metaCodeScanningAlerts],
		"a failed read is not transient: a read that keeps failing must not keep reading as read")
}

// Every repository asset says whether its alerts were read.
func TestCollect_RepoAssetsCarryAlertCoverage(t *testing.T) {
	srv := fakeGitHubWithSBOM(t, 2, map[string][]string{"org/repo0": {}})
	result, err := newTestCollector(srv).Collect(t.Context(), validConfig(t))
	require.NoError(t, err)
	repos := 0
	for _, a := range result.Assets {
		if a.Type != "github_repo" {
			continue
		}
		repos++
		require.Contains(t, a.Metadata, metaCodeScanningAlerts, a.ID)
		require.Contains(t, a.Metadata, metaSecretScanningAlerts, a.ID)
	}
	require.Equal(t, 2, repos)
}
