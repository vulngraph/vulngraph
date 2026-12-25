package github

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
		{skipNotEnabled, alertsNotEnabled, "reports secret scanning is not enabled", false},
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

	live := cov.metadata(repos[0], nil, nil, coverageNow)
	require.Equal(t, alertsUnknown, live[metaCodeScanningAlerts])
	require.Equal(t, "the GitHub App lacks Code scanning alerts: read", live[metaCodeScanningAlertsReason])
	require.Equal(t, alertsUnknown, live[metaSecretScanningAlerts])
	require.Equal(t, "the GitHub App lacks Secret scanning alerts: read", live[metaSecretScanningAlertsReason])

	archived := cov.metadata(repos[2], nil, nil, coverageNow)
	require.Equal(t, alertsUnknown, archived[metaCodeScanningAlerts])
	require.Contains(t, archived[metaCodeScanningAlertsReason], "archived")
	require.Equal(t, alertsUnknown, archived[metaSecretScanningAlerts], "a leaked credential outlives archival, so its secrets are read")

	stored := map[string]string{metaSecretScanningAlerts: alertsRead}
	require.Equal(t, alertsUnknown, cov.metadata(repos[0], nil, stored, coverageNow)[metaSecretScanningAlerts],
		"a missing permission is the repository's standing now, not a sweep's budget: it replaces a stored read")
}

// A repository with the feature off never reads clean on either path. The
// per-repo fallback hears it from GitHub (a 404); the org listing cannot tell,
// so the repository's own setting decides, and a private repository whose
// Code Security setting was not read is unknown, not read.
func TestAlertCoverage_FeatureOffNeverReadsClean(t *testing.T) {
	repos := ghasTestRepos()
	off := map[string]string{metaSecretScanning: settingDisabled, metaCodeSecurity: settingDisabled}
	on := map[string]string{metaSecretScanning: settingEnabled, metaCodeSecurity: settingEnabled}

	orgSrv, _ := ghasAPI(t, http.StatusOK, `[]`, "")
	_, _, _, orgCov := newTestCollector(orgSrv).collectGHASCovered(t.Context(), orgSrv.URL, "tok-coverage-org", repos)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /orgs/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("GET /repos/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	repoSrv := httptest.NewServer(mux)
	t.Cleanup(repoSrv.Close)
	_, _, _, repoCov := newTestCollector(repoSrv).collectGHASCovered(t.Context(), repoSrv.URL, "tok-coverage-repo", repos)

	for _, cov := range []*alertCoverage{orgCov, repoCov} {
		got := cov.metadata(repos[0], off, nil, coverageNow)
		require.Equal(t, alertsNotEnabled, got[metaCodeScanningAlerts])
		require.Equal(t, alertsNotEnabled, got[metaSecretScanningAlerts])
		require.NotContains(t, got, metaCodeScanningAlertsReadAt, "nothing was scanned, so nothing was read")
	}
	require.Equal(t, alertsRead, orgCov.metadata(repos[0], on, nil, coverageNow)[metaCodeScanningAlerts])
	require.Equal(t, alertsRead, orgCov.metadata(repos[0], on, nil, coverageNow)[metaSecretScanningAlerts])
	require.Equal(t, alertsNotEnabled, repoCov.metadata(repos[0], nil, nil, coverageNow)[metaCodeScanningAlerts], "GitHub said it is off")
	unset := orgCov.metadata(repos[0], nil, nil, coverageNow)
	require.Equal(t, alertsUnknown, unset[metaCodeScanningAlerts], "an org listing alone is not a clean result for a private repository")
	require.Contains(t, unset[metaCodeScanningAlertsReason], "Code Security")
	public := repo{Name: "pub", FullName: "org/pub", Visibility: "public", DefaultBranch: "main"}
	orgCov.set(public.FullName, kindCodeScanning, readFromSkip(skipNone, kindCodeScanning))
	require.Equal(t, alertsRead, orgCov.metadata(public, nil, nil, coverageNow)[metaCodeScanningAlerts], "a public repository is scanned without a license")
}

// The private and internal repositories GitHub Code Security is disabled on
// read "read" with no reason: the org listing answered, so zero alerts looked
// like a clean scan. Their own setting says nothing scanned them.
func TestAlertCoverage_CodeSecurityDisabledIsNotEnabled(t *testing.T) {
	for _, visibility := range []string{"private", "internal"} {
		r := repo{FullName: "example-org/" + visibility, Visibility: visibility}
		cov := newAlertCoverage()
		cov.set(r.FullName, kindCodeScanning, readFromSkip(skipNone, kindCodeScanning))
		got := cov.metadata(r, map[string]string{metaCodeSecurity: settingDisabled}, nil, coverageNow)
		require.Equal(t, alertsNotEnabled, got[metaCodeScanningAlerts], visibility)
		require.Contains(t, got[metaCodeScanningAlertsReason], "GitHub Code Security is disabled", visibility)
	}
}

// GitHub's 403 for a repository without Code Security is its answer, not a
// failed read.
func TestClassifyGHASErr_CodeSecurityMustBeEnabled(t *testing.T) {
	err := &apiError{status: http.StatusForbidden, message: "Code Security must be enabled for this repository to use code scanning."}
	require.Equal(t, skipNotEnabled, classifyGHASErr(err))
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
		got := cov.metadata(r, nil, nil, coverageNow)
		require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts], r.FullName)
		require.Equal(t, "the GitHub App lacks Secret scanning alerts: read", got[metaSecretScanningAlertsReason], r.FullName)
	}
}

// An org listing that answered covers every repository in the org.
func TestAlertCoverage_AnsweredListingIsRead(t *testing.T) {
	srv, _ := ghasAPI(t, http.StatusOK, `[]`, "")
	repos := ghasTestRepos()
	_, _, _, cov := newTestCollector(srv).collectGHASCovered(t.Context(), srv.URL, "tok-coverage-read", repos)

	live := cov.metadata(repos[0], map[string]string{metaCodeSecurity: settingEnabled}, nil, coverageNow)
	require.Equal(t, alertsRead, live[metaCodeScanningAlerts])
	require.NotContains(t, live, metaCodeScanningAlertsReason)
	require.Equal(t, alertsRead, live[metaSecretScanningAlerts])
	require.Equal(t, alertsUnknown, cov.metadata(repos[2], nil, nil, coverageNow)[metaCodeScanningAlerts], "an archived repo's code scanning is not read")
	require.Equal(t, alertsRead, cov.metadata(repos[2], nil, nil, coverageNow)[metaSecretScanningAlerts])
}

// coverageNow is the sweep clock the coverage tests read under.
var coverageNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

// A read is stamped with its day; a transient answer (a rate limit, a repository
// the sweep never reached) keeps the stored coverage and its day unchanged, so a
// repository read every sweep rewrites its asset once a day, not every sweep.
func TestAlertCoverage_TransientAnswerKeepsTheStoredCoverage(t *testing.T) {
	r := repo{FullName: "org/r", Visibility: "public"}
	read := newAlertCoverage()
	read.set(r.FullName, kindCodeScanning, readFromSkip(skipNone, kindCodeScanning))
	require.Equal(t, "2026-12-23", read.metadata(r, nil, nil, coverageNow)[metaCodeScanningAlertsReadAt])

	stored := map[string]string{
		metaCodeScanningAlerts: alertsRead, metaCodeScanningAlertsReadAt: "2026-12-22",
		metaSecretScanningAlerts: alertsUnknown, metaSecretScanningAlertsReason: "the GitHub App lacks Secret scanning alerts: read",
	}
	cut := newAlertCoverage()
	cut.set(r.FullName, kindCodeScanning, readFromSkip(skipRateLimit, kindCodeScanning))
	got := cut.metadata(r, nil, stored, coverageNow)
	require.Equal(t, alertsRead, got[metaCodeScanningAlerts], "a rate-limited sweep keeps a recent read")
	require.Equal(t, "2026-12-22", got[metaCodeScanningAlertsReadAt], "carried unchanged, never restamped")
	require.NotContains(t, got, metaCodeScanningAlertsReason)
	require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts], "a repository the sweep never reached keeps its stored answer")
	require.Equal(t, stored[metaSecretScanningAlertsReason], got[metaSecretScanningAlertsReason])

	fresh := newAlertCoverage().metadata(r, nil, nil, coverageNow)
	require.Equal(t, alertsUnknown, fresh[metaCodeScanningAlerts], "nothing stored and nothing read is unknown, never read")
	require.Equal(t, "not read", fresh[metaCodeScanningAlertsReason])

	failed := newAlertCoverage()
	failed.set(r.FullName, kindCodeScanning, readFromSkip(skipOther, kindCodeScanning))
	require.Equal(t, alertsUnknown, failed.metadata(r, nil, stored, coverageNow)[metaCodeScanningAlerts],
		"a failed read is not transient: a read that keeps failing must not keep reading as read")
}

// A carried read expires: past asset.CarriedFactHorizon (72 h) since its last
// read, or with no recorded day, a repository no sweep re-reads is unknown.
func TestAlertCoverage_CarriedReadExpires(t *testing.T) {
	r := repo{FullName: "org/r"}
	for _, tc := range []struct {
		name, at, state, reasonHas string
	}{
		{"read yesterday", "2026-12-22", alertsRead, ""},
		{"read two days ago, inside the horizon", "2026-12-21", alertsRead, ""},
		{"the horizon runs from the start of the day", "2026-12-20", alertsUnknown, "last read 2026-12-20"},
		{"read four days ago", "2026-12-19", alertsUnknown, "last read 2026-12-19, not re-read since"},
		{"no recorded day", "", alertsUnknown, "no recorded date"},
		{"unparseable day", "yesterday", alertsUnknown, "no recorded date"},
		{"today is not the future", "2026-12-23", alertsRead, ""},
		{"a day ahead of the clock never expires, so it is unknown", "2026-12-24", alertsUnknown, "is in the future"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := map[string]string{metaSecretScanningAlerts: alertsRead}
			if tc.at != "" {
				stored[metaSecretScanningAlertsReadAt] = tc.at
			}
			got := newAlertCoverage().metadata(r, nil, stored, coverageNow)
			require.Equal(t, tc.state, got[metaSecretScanningAlerts])
			if tc.reasonHas == "" {
				require.NotContains(t, got, metaSecretScanningAlertsReason)
			} else {
				require.Contains(t, got[metaSecretScanningAlertsReason], tc.reasonHas)
			}
			require.Equal(t, tc.at, got[metaSecretScanningAlertsReadAt], "the day is carried, so the reason can name it")
		})
	}
}

// A per-repo read that panicked records a failed read, never the stored one.
func TestAlertCoverage_PanickedReadIsUnknown(t *testing.T) {
	r := repo{FullName: "org/r"}
	cov := newAlertCoverage()
	cov.fail(r)
	stored := map[string]string{metaCodeScanningAlerts: alertsRead, metaCodeScanningAlertsReadAt: "2026-12-23",
		metaSecretScanningAlerts: alertsRead, metaSecretScanningAlertsReadAt: "2026-12-23"}
	got := cov.metadata(r, nil, stored, coverageNow)
	require.Equal(t, alertsUnknown, got[metaCodeScanningAlerts])
	require.Equal(t, alertsUnknown, got[metaSecretScanningAlerts])
	require.Contains(t, got[metaSecretScanningAlertsReason], "failed")

	answered := newAlertCoverage()
	answered.set(r.FullName, kindSecretScanning, readFromSkip(skipNone, kindSecretScanning))
	answered.fail(r)
	require.Equal(t, alertsRead, answered.metadata(r, nil, nil, coverageNow)[metaSecretScanningAlerts], "a kind already answered keeps its answer")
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
