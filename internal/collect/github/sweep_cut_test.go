package github

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestSweepOrder_LeastRecentlyReadFirst(t *testing.T) {
	repos := []repo{{FullName: "org/a"}, {FullName: "org/b"}, {FullName: "org/c"}, {FullName: "org/d"}}
	base := time.Unix(1_700_000_000, 0)
	cfg := map[string]string{collect.ScopeReadsConfigKey: collect.EncodeScopeReads(map[string]time.Time{
		"org/a": base.Add(2 * time.Hour),
		"org/b": base,
		"org/d": base.Add(time.Hour),
	})}
	require.Equal(t, []string{"org/c", "org/b", "org/d", "org/a"}, repoNames(sweepOrder(cfg, repos)),
		"never read first, then oldest read")
	require.Equal(t, repoNames(repos), repoNames(sweepOrder(nil, repos)), "without reads the listing order stands")
}

// A budget that reads k repositories a sweep covers an installation of n in
// ceil(n/k) sweeps and then keeps rotating: each sweep starts with the least
// recently read, as the sync stamps them (connector_scope_reads), so no
// repository waits longer than ceil(n/k) sweeps between full reads.
func TestSweepOrder_BudgetedSweepsConverge(t *testing.T) {
	const n, k = 973, 100
	repos := make([]repo, n)
	for i := range repos {
		repos[i] = repo{FullName: fmt.Sprintf("org/r%04d", i)}
	}
	reads := map[string]time.Time{}
	lastSweep := map[string]int{}
	base := time.Unix(1_700_000_000, 0)
	sweeps := (n + k - 1) / k
	for sweep := range 3 * sweeps {
		cfg := map[string]string{}
		if len(reads) > 0 {
			cfg[collect.ScopeReadsConfigKey] = collect.EncodeScopeReads(reads)
		}
		at := base.Add(time.Duration(sweep) * time.Hour)
		for _, r := range sweepOrder(cfg, repos)[:k] {
			if prev, ok := lastSweep[r.FullName]; ok {
				require.LessOrEqualf(t, sweep-prev, sweeps, "%s waited %d sweeps", r.FullName, sweep-prev)
			}
			reads[r.FullName], lastSweep[r.FullName] = at, sweep
		}
		if sweep == sweeps-1 {
			require.Len(t, reads, n, "every repository is read in full after ceil(n/k) sweeps")
		}
	}
}

func TestCollect_FullSweepStampsEveryRepositoryRead(t *testing.T) {
	c := newTestCollector(fakeGitHub(t, 3))
	res, err := c.Collect(context.Background(), validConfig(t))
	require.NoError(t, err)
	require.False(t, res.Partial)
	require.ElementsMatch(t, []string{"org/repo0", "org/repo1", "org/repo2"}, res.ReadScopes)
	require.Empty(t, res.UnreadScopes)
}

// TestCollect_DeadlineDuringSourceScanKeepsTheReadPart pins the budget cut: a
// sweep whose context ends mid-way through the source scan returns what it read
// through every phase, partial, naming the rest unread — never an error that
// throws the read part away, and never a completeness claim that would retire
// an unread repository.
func TestCollect_DeadlineDuringSourceScanKeepsTheReadPart(t *testing.T) {
	c := newTestCollector(fakeGitHub(t, 4))
	// One scan at a time, repo2 last (it was read most recently): a scan
	// releases its slot only after recording its repository, so every other
	// repository is recorded before repo2's scan starts and ends the sweep.
	c.sourceScanConcurrency = 1
	cfg := validConfig(t)
	cfg[collect.ScopeReadsConfigKey] = collect.EncodeScopeReads(map[string]time.Time{"org/repo2": time.Now()})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tree := c.workflowTree
	c.workflowTree = func(rctx context.Context, baseURL, token string, r repo) ([]string, bool) {
		if r.FullName == "org/repo2" {
			cancel()
			return nil, false
		}
		return tree(rctx, baseURL, token, r)
	}
	res, err := c.Collect(ctx, cfg)
	require.NoError(t, err, "a cut sweep returns what it read")
	require.True(t, res.Partial)
	require.Equal(t, []string{"org/repo2"}, res.UnreadScopes)
	require.ElementsMatch(t, []string{"org/repo0", "org/repo1", "org/repo3"}, res.ReadScopes)
	for _, se := range res.CompletedEnumerations {
		name, ok := strings.CutSuffix(se.Scope, "/"+repoWorkflowsFamily)
		require.True(t, ok, "a cut sweep proves no listing complete but a read repository's own workflows: %s", se.Scope)
		require.Contains(t, res.ReadScopes, name, "an unread repository's workflows are never claimed")
	}
	for _, a := range res.Assets {
		require.NotEqual(t, "org/repo2", a.ID, "an unread repository is not written with its facts missing")
	}
	var repos []string
	for _, a := range res.Assets {
		if a.Type == "github_repo" {
			repos = append(repos, a.ID)
		}
	}
	slices.Sort(repos)
	require.Equal(t, []string{"org/repo0", "org/repo1", "org/repo3"}, repos)
	require.Contains(t, res.PartialReasons, cutReason(cutInSources, 1, 4))
	require.True(t, res.BudgetOnly, "the deadline is the only cause: the next sync continues: %q", res.PartialReasons)
}

func TestCollect_DeadlineBeforeSourceScanReadsNoRepository(t *testing.T) {
	c := newTestCollector(fakeGitHub(t, 2))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.SetPriorRepoMetadata(func(context.Context, []string) (map[string]map[string]string, error) {
		cancel()
		return nil, errors.New("context canceled")
	})
	res, err := c.Collect(ctx, validConfig(t))
	require.NoError(t, err)
	require.True(t, res.Partial)
	require.ElementsMatch(t, []string{"org/repo0", "org/repo1"}, res.UnreadScopes)
	require.Empty(t, res.ReadScopes)
	require.Empty(t, res.Assets)
	require.Empty(t, res.CompletedEnumerations)
	require.Contains(t, res.PartialReasons, cutReason(cutBeforeSources, 2, 2))
	require.False(t, res.BudgetOnly, "a sweep that read no repository made no progress")
}
