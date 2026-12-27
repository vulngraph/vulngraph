package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

const sbomBudgetToken = "sbom-fixture-token"

// sbomFleet is n settled repositories with known tree SHAs, so a read of one is
// stored and served on the next sweep.
func sbomFleet(n int) ([]repo, map[string]string) {
	repos := make([]repo, n)
	trees := make(map[string]string, n)
	for i := range repos {
		name := fmt.Sprintf("org/repo%03d", i)
		repos[i] = repo{Name: fmt.Sprintf("repo%03d", i), FullName: name, DefaultBranch: "main", PushedAt: "2020-01-01T00:00:00Z"}
		trees[name] = "tree-" + name
	}
	return repos, trees
}

// sbomFleetAPI answers every repository's SBOM requests and counts how many
// reports were generated, and for which repositories.
type sbomFleetAPI struct {
	mu        sync.Mutex
	generated map[string]int
	// generate, when set, answers a generate-report request instead of a
	// created report.
	generate func(r *http.Request) *http.Response
}

func (a *sbomFleetAPI) total() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, c := range a.generated {
		n += c
	}
	return n
}

func (a *sbomFleetAPI) reset() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.generated = map[string]int{}
}

func (a *sbomFleetAPI) serve(r *http.Request) (*http.Response, error) {
	if r.URL.Host != "api.github.com" {
		return sbomReply(r, 200, sbomTestDoc, ""), nil
	}
	if !strings.HasSuffix(r.URL.Path, "/generate-report") {
		return sbomReply(r, 302, "", sbomTestURL), nil
	}
	name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/repos/"), "/dependency-graph/sbom/generate-report")
	a.mu.Lock()
	a.generated[name]++
	a.mu.Unlock()
	if a.generate != nil {
		return a.generate(r), nil
	}
	reportURL := sbomTestAPI + "/repos/" + name + "/dependency-graph/sbom/fetch-report/" + sbomFixtureUUID
	return sbomReply(r, 201, jsonString(map[string]string{"sbom_url": reportURL}), ""), nil
}

func newSBOMFleet(t *testing.T) (*Collector, *sbomFleetAPI) {
	t.Helper()
	api := &sbomFleetAPI{generated: map[string]int{}}
	c := sbomTestCollector(api.serve)
	t.Cleanup(func() { rateLimitStates.Delete(sbomBudgetToken) })
	return c, api
}

func completeCount(coverage map[string]string) int {
	n := 0
	for _, v := range coverage {
		if v == coverageComplete {
			n++
		}
	}
	return n
}

func TestCollectPackages_ReadBudgetBoundsASweepAndTheRestIsReadNext(t *testing.T) {
	c, api := newSBOMFleet(t)
	repos, trees := sbomFleet(sbomMaxReadsPerSweep + 30)
	// Unsettled pushes are never stored, so every sweep has to choose again.
	for i := range repos {
		repos[i].PushedAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	}
	cache := derivationCache{store: newFakeDerivationStore(), connectorID: "conn-1"}
	ctx := t.Context()

	_, _, coverage, rollup := c.collectPackages(ctx, sbomTestAPI, sbomBudgetToken, repos, cache, trees)
	require.Equal(t, sbomMaxReadsPerSweep, api.total(), "a sweep asks GitHub for no more SBOMs than its budget")
	require.Equal(t, sbomRollup{read: sbomMaxReadsPerSweep, skipped: 30}, rollup)
	require.Equal(t, sbomMaxReadsPerSweep, completeCount(coverage))
	firstSweep := map[string]bool{}
	for name := range api.generated {
		firstSweep[name] = true
	}

	api.reset()
	_, _, coverage, rollup = c.collectPackages(ctx, sbomTestAPI, sbomBudgetToken, repos, cache, trees)
	require.Equal(t, sbomMaxReadsPerSweep, api.total())
	for _, r := range repos {
		if !firstSweep[r.FullName] {
			require.Equal(t, 1, api.generated[r.FullName], "%s was never read, so it goes before any repository read before", r.FullName)
			require.Equal(t, coverageComplete, coverage[r.FullName])
		}
	}
	require.Equal(t, sbomMaxReadsPerSweep, rollup.read)
}

func TestCollectPackages_StoredSBOMsCostNoReadsAndNoBudget(t *testing.T) {
	c, api := newSBOMFleet(t)
	repos, trees := sbomFleet(sbomMaxReadsPerSweep + 30)
	cache := derivationCache{store: newFakeDerivationStore(), connectorID: "conn-1"}

	for sweep := 0; sweep < 2; sweep++ {
		c.collectPackages(t.Context(), sbomTestAPI, sbomBudgetToken, repos, cache, trees)
	}
	api.reset()
	_, _, coverage, rollup := c.collectPackages(t.Context(), sbomTestAPI, sbomBudgetToken, repos, cache, trees)

	require.Zero(t, api.total(), "every repository is served from its stored SBOM")
	require.Equal(t, sbomRollup{read: len(repos)}, rollup)
	require.Equal(t, len(repos), completeCount(coverage))
}

func TestCollectPackages_WithoutAStoreEveryRepositoryIsRead(t *testing.T) {
	c, api := newSBOMFleet(t)
	repos, trees := sbomFleet(sbomMaxReadsPerSweep + 30)

	_, _, _, rollup := c.collectPackages(t.Context(), sbomTestAPI, sbomBudgetToken, repos, derivationCache{}, trees)

	require.Equal(t, len(repos), api.total())
	require.Equal(t, sbomRollup{read: len(repos)}, rollup)
}

func TestCollectPackages_RateLimitStopsTheSweepsReads(t *testing.T) {
	c, api := newSBOMFleet(t)
	api.generate = func(r *http.Request) *http.Response {
		resp := sbomReply(r, http.StatusTooManyRequests, "", "")
		resp.Header.Set("Retry-After", "3600")
		return resp
	}
	repos, trees := sbomFleet(40)
	store := newFakeDerivationStore()
	cache := derivationCache{store: store, connectorID: "conn-1"}

	_, _, coverage, rollup := c.collectPackages(t.Context(), sbomTestAPI, sbomBudgetToken, repos, cache, trees)

	require.LessOrEqual(t, api.total(), sbomConcurrency, "reads already in flight are the only ones that reach GitHub")
	require.Zero(t, rollup.read)
	require.Positive(t, rollup.rateLimited)
	require.Positive(t, rollup.skipped, "once a read is rate limited the reads not yet started are not attempted")
	require.Equal(t, len(repos), rollup.rateLimited+rollup.skipped, "every repository is counted exactly once")
	require.Zero(t, completeCount(coverage), "an unread repository is unknown, never complete")
	for _, r := range repos {
		require.False(t, store.has(r.FullName, derivationSBOMState), "a rate-limited read leaves the repository first in line")
	}
}

func TestCollectPackages_RetryDelaysAreRemembered(t *testing.T) {
	tests := []struct {
		name          string
		status        int
		first, second func(n int) sbomRollup
		coverage      string
	}{
		{
			"failed read", http.StatusInternalServerError,
			func(n int) sbomRollup { return sbomRollup{failed: n} },
			func(n int) sbomRollup { return sbomRollup{backoff: n} },
			"unknown",
		},
		{
			"dependency graph not enabled", http.StatusNotFound,
			func(n int) sbomRollup { return sbomRollup{notEnabled: n} },
			func(n int) sbomRollup { return sbomRollup{notEnabled: n} },
			coverageNotEnabled,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, api := newSBOMFleet(t)
			api.generate = func(r *http.Request) *http.Response { return sbomReply(r, tt.status, "", "") }
			repos, trees := sbomFleet(5)
			cache := derivationCache{store: newFakeDerivationStore(), connectorID: "conn-1"}

			_, _, coverage, rollup := c.collectPackages(t.Context(), sbomTestAPI, sbomBudgetToken, repos, cache, trees)
			require.Equal(t, tt.first(len(repos)), rollup)
			require.Zero(t, completeCount(coverage))

			api.reset()
			_, _, coverage, rollup = c.collectPackages(t.Context(), sbomTestAPI, sbomBudgetToken, repos, cache, trees)
			require.Zero(t, api.total(), "a repository in its retry delay is not asked for again")
			require.Equal(t, tt.second(len(repos)), rollup)
			for _, r := range repos {
				require.Equal(t, tt.coverage, coverage[r.FullName])
			}
		})
	}
}

func TestSBOMRollup_NotEnabledRepositoriesNeverKeepASweepPartial(t *testing.T) {
	r := sbomRollup{read: 3, notEnabled: 40}
	require.Zero(t, r.unread())
	require.Empty(t, r.reason(), "nothing readable is waiting, so there is nothing to explain")
}

func TestPlanSBOMReads(t *testing.T) {
	at := func(h int) time.Time { return time.Date(2026, 1, 1, h, 0, 0, 0, time.UTC) }
	candidates := []sbomCandidate{
		{repo: repo{FullName: "org/c"}, lastAttempt: at(5)},
		{repo: repo{FullName: "org/b"}, lastAttempt: at(3)},
		{repo: repo{FullName: "org/z"}},
		{repo: repo{FullName: "org/a"}},
		{repo: repo{FullName: "org/d"}, lastAttempt: at(3)},
	}
	names := func(rs []repo) []string {
		var out []string
		for _, r := range rs {
			out = append(out, r.FullName)
		}
		return out
	}
	tests := []struct {
		name         string
		budget       int
		read, wanted []string
	}{
		{"budget below the candidates", 3, []string{"org/a", "org/z", "org/b"}, []string{"org/d", "org/c"}},
		{"budget of every candidate", 5, []string{"org/a", "org/z", "org/b", "org/d", "org/c"}, nil},
		{"no budget reads nothing", 0, nil, []string{"org/a", "org/z", "org/b", "org/d", "org/c"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			read, deferred := planSBOMReads(append([]sbomCandidate(nil), candidates...), tt.budget)
			require.Equal(t, tt.read, names(read), "never-attempted first, then oldest attempt, ties by name")
			require.Equal(t, tt.wanted, names(deferred))
		})
	}
}

func TestClassifySBOMErr(t *testing.T) {
	wrap := func(err error) error { return fmt.Errorf("fetchSBOM: %w", err) }
	tests := []struct {
		name string
		err  error
		want sbomOutcome
	}{
		{"rate wait past the deadline", wrap(fmt.Errorf("SBOM API rate wait: reset in 10m0s: %w", errRateLimitWait)), sbomRateLimited},
		{"retry wait past the report deadline", wrap(fmt.Errorf("SBOM wait of 1m0s exceeds the remaining report deadline: %w", errRateLimitWait)), sbomRateLimited},
		{"403 with an empty budget", wrap(&apiError{status: 403, rateLimited: true}), sbomRateLimited},
		{"429", wrap(&apiError{status: 429, rateLimited: true}), sbomRateLimited},
		{"404", wrap(&apiError{status: 404}), sbomNotEnabled},
		{"403 permission", wrap(&apiError{status: 403}), sbomFailed},
		{"500", wrap(&apiError{status: 500}), sbomFailed},
		{"report pending past its polls", errors.New("SBOM report remains pending after bounded polling"), sbomFailed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, classifySBOMErr(tt.err))
		})
	}
}

func TestSBOMRollup(t *testing.T) {
	tests := []struct {
		name       string
		rollup     sbomRollup
		unread     int
		wantReason string
	}{
		{"all read", sbomRollup{read: 10}, 0, ""},
		{"nothing to read", sbomRollup{}, 0, ""},
		{
			"deferred by budget", sbomRollup{read: 7, skipped: 3}, 3,
			"SBOM read for 7 of 10 readable repositories; 3 deferred to later sweeps by the per-sweep read budget; the others report sbom_coverage unknown",
		},
		{
			"every class", sbomRollup{read: 1, skipped: 2, rateLimited: 3, notEnabled: 4, failed: 5}, 10,
			"SBOM read for 1 of 11 readable repositories; 2 deferred to later sweeps by the per-sweep read budget, 3 stopped by GitHub rate limits, 5 failed; the others report sbom_coverage unknown; 4 more have no dependency graph enabled (sbom_coverage not_enabled) and are not covered",
		},
		{
			"in a retry delay after a failure", sbomRollup{read: 4, backoff: 1}, 1,
			"SBOM read for 4 of 5 readable repositories; 1 in their retry delay after a failed read; the others report sbom_coverage unknown",
		},
		{
			"none read", sbomRollup{failed: 2}, 2,
			"SBOM read for 0 of 2 readable repositories; 2 failed; the others report sbom_coverage unknown",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.unread, tt.rollup.unread())
			require.Equal(t, tt.wantReason, tt.rollup.reason())
		})
	}
}

// The collector writes sbom_coverage and the asset domain reads it back; a
// spelling that drifted would turn every repository into "unread".
func TestSBOMCoverageVocabularyMatchesTheAssetDomain(t *testing.T) {
	require.Equal(t, asset.SBOMCoverageComplete, coverageComplete)
	require.Equal(t, asset.SBOMCoverageArchived, coverageArchived)
	require.Equal(t, asset.SBOMCoverageNotEnabled, coverageNotEnabled)
	require.Equal(t, asset.MetaSBOMCoverage, "sbom_coverage")
}

func TestSBOMRollupCountsEveryOutcomeOnce(t *testing.T) {
	var r sbomRollup
	for _, o := range []sbomOutcome{sbomRead, sbomRateLimited, sbomNotEnabled, sbomFailed, sbomSkipped, sbomSkipped, sbomBackoff} {
		r.add(o)
	}
	require.Equal(t, sbomRollup{read: 1, rateLimited: 1, notEnabled: 1, failed: 1, skipped: 2, backoff: 1}, r)
}

// A repository in its retry delay after a failed read is a gap, not a budget:
// counted as deferred, it read as in progress for the whole delay and again
// on every failure after it.
func TestSBOMRollup_RetryDelayAfterAFailureIsAGap(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    sbomRollup
		gap  bool
	}{
		{"read budget only", sbomRollup{read: 3, skipped: 9}, false},
		{"rate limited", sbomRollup{read: 3, rateLimited: 2}, false},
		{"in a retry delay", sbomRollup{read: 3, backoff: 1}, true},
		{"failed this sweep", sbomRollup{read: 3, failed: 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) { require.Equal(t, tc.gap, tc.r.gap()) })
	}
}

func TestCollect_SBOMRollupReachesThePartialReasons(t *testing.T) {
	total := sbomMaxReadsPerSweep + 5
	sboms := make(map[string][]string, total)
	for i := 0; i < total; i++ {
		sboms[fmt.Sprintf("org/repo%d", i)] = []string{}
	}
	srv := fakeGitHubWithSBOM(t, total, sboms)
	c := newTestCollector(srv)
	c.SetDerivationStore(newFakeDerivationStore())
	cfg := validConfig(t)
	cfg[collect.ConnectorIDConfigKey] = "conn-1"

	result, err := c.Collect(t.Context(), cfg)

	require.NoError(t, err)
	require.True(t, result.Partial)
	require.Condition(t, func() bool {
		for _, reason := range result.PartialReasons {
			if strings.Contains(reason, fmt.Sprintf("SBOM read for %d of %d readable repositories", sbomMaxReadsPerSweep, total)) {
				return true
			}
		}
		return false
	}, "partial reasons: %v", result.PartialReasons)
}

func TestCollect_RepositoryWithoutTheDependencyGraphIsNotAReasonToBePartial(t *testing.T) {
	srv := fakeGitHubWithSBOM(t, 2, map[string][]string{"org/repo0": {}})
	result, err := newTestCollector(srv).Collect(t.Context(), validConfig(t))
	require.NoError(t, err)
	for _, reason := range result.PartialReasons {
		require.NotContains(t, reason, "SBOM")
	}
}

// TestReadRepositories_SBOMsAfterTheScanKeepTheirShare pins the SBOM lane: a
// source scan that would run to the sweep's deadline stops at the time held
// back for the SBOMs that wait for it, those are still read, and the sweep is
// cut there as if the deadline had ended it.
func TestReadRepositories_SBOMsAfterTheScanKeepTheirShare(t *testing.T) {
	srv := fakeGitHubWithSBOM(t, 2, map[string][]string{
		"org/repo0": {"pkg:npm/lodash@4.17.21"},
		"org/repo1": {"pkg:npm/left-pad@1.3.0"},
	})
	c := newTestCollector(srv)
	reserveLane(c, "org/repo1")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute) // room for a report (sbomReportTimeout)
	defer cancel()
	repos := []repo{{FullName: "org/repo0", Name: "repo0", DefaultBranch: "main"}, {FullName: "org/repo1", Name: "repo1", DefaultBranch: "main"}}
	// A store whose heads read answered for none: every SBOM waits for the scan.
	cache := derivationCache{store: newFakeDerivationStore(), connectorID: "conn-lane"}
	out := c.readRepositories(ctx, newSweepPhases(), srv.URL, "ghs_installation_token", repos, nil, appInventory{}, "", cache)

	require.NoError(t, ctx.Err(), "the sweep's own deadline did not end it")
	require.True(t, out.sourcesCut, "the scan stopped at the SBOM reserve")
	require.Equal(t, cutAtSBOMReserve, out.cutPhase)
	require.Positive(t, out.sbomRollup.read, "the SBOMs after the scan were read in their own share: %+v", out.sbomRollup)
	require.Equal(t, "complete", out.sbomCoverage["org/repo0"])
}

// reserveLane makes c hold back the sweep's last moments for the SBOM reads
// (300ms in) and blocks the named repository's scan until its context ends,
// or five seconds: a scan that would take the rest of the sweep, which a
// collector without the reserve finishes, and the test then fails.
func reserveLane(c *Collector, slow string) {
	c.sourcesStop = func(_ context.Context, now time.Time) (time.Time, bool) { return now.Add(300 * time.Millisecond), true }
	tree := c.workflowTree
	c.workflowTree = func(rctx context.Context, baseURL, token string, r repo) ([]string, bool) {
		if r.FullName == slow {
			select {
			case <-rctx.Done():
			case <-time.After(5 * time.Second):
			}
			return nil, false
		}
		return tree(rctx, baseURL, token, r)
	}
}

// TestCollect_SBOMReserveCutIsACutSweep: a source scan stopped at the time held
// back for the SBOMs cuts the sweep exactly as its deadline would: the
// repository it did not finish is unread, nothing is proven complete, and the
// next sweep continues.
func TestCollect_SBOMReserveCutIsACutSweep(t *testing.T) {
	c := newTestCollector(fakeGitHub(t, 2))
	c.SetDerivationStore(newFakeDerivationStore()) // no heads read: every SBOM waits for the scan
	c.sourceScanConcurrency = 1
	reserveLane(c, "org/repo1")
	cfg := validConfig(t)
	cfg[collect.ConnectorIDConfigKey] = "conn-reserve"
	cfg[collect.ScopeReadsConfigKey] = collect.EncodeScopeReads(map[string]time.Time{"org/repo1": time.Now()})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()

	res, err := c.Collect(ctx, cfg)
	require.NoError(t, err)
	require.NoError(t, ctx.Err(), "the sweep's own deadline did not end it")
	require.True(t, res.Partial)
	require.Equal(t, []string{"org/repo1"}, res.UnreadScopes)
	require.Equal(t, []string{"org/repo0"}, res.ReadScopes)
	require.Empty(t, res.CompletedEnumerations, "a cut sweep proves no listing complete")
	require.Contains(t, res.PartialReasons, cutReason(cutAtSBOMReserve, 1, 2))
	require.True(t, res.BudgetOnly, "the reserve is a budget: %q", res.PartialReasons)
}

// A split sweep's batches each note their own SBOM counts; the join reports
// one installation-wide count in their place, so no batch's "36 of 37" reads
// as the installation's readable-repository count.
func TestJoin_SBOMNotesAddUpToOneNote(t *testing.T) {
	a := sbomRollup{read: 36, failed: 1, notEnabled: 2}
	b := sbomRollup{read: 48, failed: 1, skipped: 3, notEnabled: 4}
	clean := sbomRollup{read: 10}
	part := func(r sbomRollup, scopes ...string) collect.Part {
		res := collect.Result{Partial: r.reason() != ""}
		if note := r.reason(); note != "" {
			res.PartialReasons = []string{"an unrelated note", note}
		}
		carry, err := json.Marshal(partCarry{SBOM: r.carry()})
		require.NoError(t, err)
		return collect.Part{Result: res, Carry: carry, Scopes: scopes}
	}
	res, err := New().join(context.Background(), []collect.Part{part(a, "org/a"), part(clean, "org/c"), part(b, "org/b")}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{
		"an unrelated note",
		"SBOM read for 94 of 99 readable repositories; 3 deferred to later sweeps by the per-sweep read budget, 2 failed; " +
			"the others report sbom_coverage unknown; 6 more have no dependency graph enabled (sbom_coverage not_enabled) and are not covered",
	}, res.PartialReasons)

	// Two batches with the same counts write the same note, which the merge
	// keeps once; the total still counts both.
	res, err = New().join(context.Background(), []collect.Part{part(a, "org/a"), part(a, "org/b")}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"an unrelated note",
		"SBOM read for 72 of 74 readable repositories; 2 failed; the others report sbom_coverage unknown; " +
			"4 more have no dependency graph enabled (sbom_coverage not_enabled) and are not covered"}, res.PartialReasons)

	// A carry without counts (written before they were carried) leaves the
	// notes as the parts wrote them, rather than total without it.
	old := part(b, "org/b")
	old.Carry = []byte(`{}`)
	res, err = New().join(context.Background(), []collect.Part{part(a, "org/a"), old}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"an unrelated note", a.reason(), b.reason()}, res.PartialReasons)
}
