package github

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// A sweep the collection deadline cut is a budget only when nothing else made
// it partial; one cut before any repository was read is no progress.
func TestCutResults_BudgetOnly(t *testing.T) {
	repos := []repo{{FullName: "org/a"}, {FullName: "org/b"}, {FullName: "org/c"}}
	read := map[string]bool{"org/a": true}
	var rateLimited, denied partialCauses
	rateLimited.budget("GitHub alert reads were rate limited on 3 repository reads")
	denied.gap("GitHub App lacks security_events: code scanning alerts are unknown on 3 repositories")

	for _, tc := range []struct {
		name string
		full collect.Result
		want bool
	}{
		{"only the deadline", collect.Result{}, true},
		{"a rate limit before the deadline", collect.Result{Partial: true, BudgetOnly: true, PartialReasons: rateLimited.reasons}, true},
		{"a permission gap before the deadline", collect.Result{Partial: true, PartialReasons: denied.reasons}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := cutResult(tc.full, repos, read, nil, cutInSources)
			require.True(t, res.Partial)
			require.Equal(t, tc.want, res.BudgetOnly)
			require.Equal(t, []string{"org/a"}, res.ReadScopes)
			require.Contains(t, res.PartialReasons[len(res.PartialReasons)-1], "read 1 of 3 repositories; the next sync continues with the rest")
		})
	}
	t.Run("cut before any repository was read", func(t *testing.T) {
		res := earlyCutResult(repos, false, ghasOutput{}, rateLimited)
		require.True(t, res.Partial)
		require.False(t, res.BudgetOnly)
	})
}

// A rate limit is a budget; a permission gap or a failed read is not.
func TestGHASCauses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		stats *ghasStats
		other bool
	}{
		{"rate limited only", &ghasStats{rateLimited: 2}, false},
		{"a failed read", &ghasStats{rateLimited: 2, failed: 1}, true},
		{"a missing permission", &ghasStats{denied: map[ghasKind]int{kindCodeScanning: 4}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.stats.causes()
			require.NotEmpty(t, c.reasons)
			require.Equal(t, tc.other, c.other)
		})
	}
}
