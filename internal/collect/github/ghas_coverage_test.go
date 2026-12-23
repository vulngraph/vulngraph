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
	}{
		{skipNone, alertsRead, ""},
		{skipNotEnabled, alertsNotEnabled, "not enabled"},
		{skipUnlicensed, alertsNotEnabled, "not licensed"},
		{skipPermission, alertsUnknown, "lacks Secret scanning alerts: read"},
		{skipRateLimit, alertsUnknown, "rate limits"},
		{skipOther, alertsUnknown, "failed"},
	} {
		got := readFromSkip(tc.skip, kindSecretScanning)
		require.Equal(t, tc.state, got.state, tc.skip)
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

	live := cov.metadata(repos[0])
	require.Equal(t, alertsUnknown, live[metaCodeScanningAlerts])
	require.Equal(t, "the GitHub App lacks Code scanning alerts: read", live[metaCodeScanningAlertsReason])
	require.Equal(t, alertsUnknown, live[metaSecretScanningAlerts])
	require.Equal(t, "the GitHub App lacks Secret scanning alerts: read", live[metaSecretScanningAlertsReason])

	archived := cov.metadata(repos[2])
	require.Equal(t, alertsUnknown, archived[metaCodeScanningAlerts])
	require.Contains(t, archived[metaCodeScanningAlertsReason], "archived")
	require.Equal(t, alertsUnknown, archived[metaSecretScanningAlerts], "a leaked credential outlives archival, so its secrets are read")
}

// Where the org listings are not served, each repository's own answer is
// recorded: one refused for the permission is unknown, one with the feature
// off is not_enabled.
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
		got := cov.metadata(r)
		require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts], r.FullName)
		require.Equal(t, "the GitHub App lacks Secret scanning alerts: read", got[metaSecretScanningAlertsReason], r.FullName)
	}
	require.Equal(t, alertsNotEnabled, cov.metadata(repos[0])[metaCodeScanningAlerts])
}

// An org listing that answered covers every repository in the org.
func TestAlertCoverage_AnsweredListingIsRead(t *testing.T) {
	srv, _ := ghasAPI(t, http.StatusOK, `[]`, "")
	repos := ghasTestRepos()
	_, _, _, cov := newTestCollector(srv).collectGHASCovered(t.Context(), srv.URL, "tok-coverage-read", repos)

	live := cov.metadata(repos[0])
	require.Equal(t, alertsRead, live[metaCodeScanningAlerts])
	require.NotContains(t, live, metaCodeScanningAlertsReason)
	require.Equal(t, alertsRead, live[metaSecretScanningAlerts])
	require.Equal(t, alertsUnknown, cov.metadata(repos[2])[metaCodeScanningAlerts], "an archived repo's code scanning is not read")
	require.Equal(t, alertsRead, cov.metadata(repos[2])[metaSecretScanningAlerts])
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

// A repository no read reached is unknown, never read.
func TestAlertCoverage_UnrecordedRepoIsUnknown(t *testing.T) {
	got := newAlertCoverage().metadata(repo{FullName: "org/never"})
	require.Equal(t, alertsUnknown, got[metaCodeScanningAlerts])
	require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts])
	require.Equal(t, "not read this sweep", got[metaSecretScanningAlertsReason])
}
