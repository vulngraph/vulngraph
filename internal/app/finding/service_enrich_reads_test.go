package finding

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// narrowRepo is a fakeRepo with the narrow enrich reads.
type narrowRepo struct {
	fakeRepo
	counts map[string]int
	flags  map[string]bool
	err    error
}

func (r *narrowRepo) OpenPrivescCounts(context.Context, []string) (map[string]int, error) {
	return r.counts, r.err
}

func (r *narrowRepo) KnownExploited(context.Context, []string) (map[string]bool, error) {
	return r.flags, r.err
}

func TestOpenPrivescCounts(t *testing.T) {
	resolved := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	stored := []Finding{
		{ID: "p1", Type: PrivescType, ResourceID: "r1"},
		{ID: "p2", Type: PrivescType, ResourceID: "r1"},
		{ID: "p3", Type: PrivescType, ResourceID: "r1", ResolvedAt: resolved},
		{ID: "c1", Type: "vulnerability", ResourceID: "r1"},
		{ID: "p4", Type: PrivescType, ResourceID: "r2"},
		{ID: "p5", Type: PrivescType, ResourceID: "r3"},
	}
	cases := []struct {
		name    string
		repo    Repo
		ids     []string
		want    map[string]int
		wantErr bool
	}{
		{"hydrated fallback counts open privesc only", &fakeRepo{stored: stored}, []string{"r1", "r2", "r9"}, map[string]int{"r1": 2, "r2": 1}, false},
		{"no resources reads nothing", &narrowRepo{err: errors.New("must not be called")}, nil, map[string]int{}, false},
		{"narrow reader answers", &narrowRepo{counts: map[string]int{"r1": 7}}, []string{"r1"}, map[string]int{"r1": 7}, false},
		{"narrow read failure is an error", &narrowRepo{err: errors.New("ch down")}, []string{"r1"}, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NewService(c.repo).OpenPrivescCounts(context.Background(), c.ids)
			if c.wantErr {
				require.Error(t, err)
				require.Nil(t, got, "a failed read is never an empty map")
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.want, got)
		})
	}
}

func TestKnownExploited(t *testing.T) {
	stored := []Finding{{ID: "k1", KnownExploited: true}, {ID: "k2"}}
	cases := []struct {
		name    string
		repo    Repo
		ids     []string
		want    map[string]bool
		wantErr bool
	}{
		{"hydrated fallback", &fakeRepo{stored: stored}, []string{"k1", "k2", "k9"}, map[string]bool{"k1": true}, false},
		{"no ids reads nothing", &narrowRepo{err: errors.New("must not be called")}, nil, map[string]bool{}, false},
		{"narrow reader answers", &narrowRepo{flags: map[string]bool{"k2": true}}, []string{"k2"}, map[string]bool{"k2": true}, false},
		{"narrow read failure is an error", &narrowRepo{err: errors.New("ch down")}, []string{"k1"}, nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := NewService(c.repo).KnownExploited(context.Background(), c.ids)
			if c.wantErr {
				require.Error(t, err)
				require.Nil(t, got, "an unread flag is never \"not flagged\"")
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.want, got)
		})
	}
}

// The narrow reads stay narrow: argMax, never FINAL, none of the wide
// columns, and the KEV read never touches the findings table.
func TestEnrichReadQueriesStayNarrow(t *testing.T) {
	for name, q := range map[string]string{"privesc": openPrivescCountsQ, "kev": knownExploitedQ} {
		require.NotContains(t, q, "FINAL", name)
		for _, wide := range []string{"title", "description", "remediation", "tags"} {
			require.NotContains(t, q, wide, name)
		}
	}
	require.Equal(t, 2, strings.Count(openPrivescCountsQ, "%[1]s"), "the resource list binds twice")
	require.Contains(t, openPrivescCountsQ, "resource_id IN (%[1]s) AND type = '"+PrivescType+"' AND "+NotAlertOnlyCond,
		"candidates are pruned by resource and type before the id lookup")
	require.NotContains(t, knownExploitedQ, "findings ", "the flag lives in finding_enrichment only")
}
