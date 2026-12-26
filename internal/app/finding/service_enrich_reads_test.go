package finding

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// narrowRepo is a fakeRepo whose narrow enrich reads answer counts and flags,
// or fail with err.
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

func (r *narrowRepo) OpenByChecks(context.Context, string, []string, []string) (map[string]CheckListing, error) {
	if r.err != nil {
		return nil, r.err
	}
	return map[string]CheckListing{"CVE-1": {Members: []CheckMember{{ID: "fl-1"}}}}, nil
}

func (r *narrowRepo) ResolutionStates(context.Context, []string) (map[string]bool, error) {
	return r.flags, r.err
}

func TestOpenByChecksAndResolutionStates(t *testing.T) {
	ctx := context.Background()
	keys := []string{"package_finding_id"}

	got, err := NewService(&narrowRepo{err: errors.New("must not be called")}).OpenByChecks(ctx, "vm_vuln", nil, keys)
	require.NoError(t, err, "no checks reads nothing")
	require.Empty(t, got)
	got, err = NewService(&narrowRepo{}).OpenByChecks(ctx, "vm_vuln", []string{"CVE-1"}, keys)
	require.NoError(t, err)
	require.Equal(t, []CheckMember{{ID: "fl-1"}}, got["CVE-1"].Members)
	got, err = NewService(&narrowRepo{err: errors.New("ch down")}).OpenByChecks(ctx, "vm_vuln", []string{"CVE-1"}, keys)
	require.Error(t, err)
	require.Nil(t, got, "a failed listing is never an empty one")

	states, err := NewService(&narrowRepo{err: errors.New("must not be called")}).ResolutionStates(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, states)
	states, err = NewService(&narrowRepo{flags: map[string]bool{"f1": true}}).ResolutionStates(ctx, []string{"f1", "gone"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"f1": true}, states)
	states, err = NewService(&narrowRepo{err: errors.New("ch down")}).ResolutionStates(ctx, []string{"f1"})
	require.Error(t, err)
	require.Nil(t, states, "an unread state is never \"open\"")
}

func TestOpenPrivescCounts(t *testing.T) {
	cases := []struct {
		name    string
		repo    Repo
		ids     []string
		want    map[string]int
		wantErr bool
	}{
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
	cases := []struct {
		name    string
		repo    Repo
		ids     []string
		want    map[string]bool
		wantErr bool
	}{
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
	require.Contains(t, openPrivescCountsQ, "cur_type = '"+PrivescType+"'", "the latest row's type decides")
	require.Contains(t, openPrivescCountsQ, "cur_resolved < toDateTime('2000-01-01 00:00:00')", "the latest row's resolution decides")
	require.NotContains(t, knownExploitedQ, "findings ", "the flag lives in finding_enrichment only")

	for name, q := range map[string]string{"by_checks": openByChecksQ, "resolution": resolutionStatesQ} {
		require.NotContains(t, q, "FINAL", name)
		for _, wide := range []string{"title", "description", "remediation"} {
			require.NotContains(t, q, wide, name)
		}
	}
	require.NotContains(t, resolutionStatesQ, "tags", "the recheck reads the resolution only")
	require.Contains(t, openByChecksQ, "mapFilter((mk, mv) -> has(?, mk), tags)", "only the named metadata keys leave the server")
	require.Equal(t, 3, strings.Count(openByChecksQ, "%[1]s"), "the check list binds three times")
	require.Contains(t, openByChecksQ, "WHERE source = ? AND id IN (SELECT id FROM findings WHERE source = ? AND check_id IN (%[1]s))",
		"the source prunes by primary key before the latest row is chosen, as List does")
	require.Contains(t, openByChecksQ, "HAVING cur_check IN (%[1]s) AND cur_resolved < toDateTime('2000-01-01 00:00:00')",
		"the latest row's check and resolution decide")
	require.Contains(t, openByChecksQ, "LIMIT ? BY m.cur_check", "each check's listing is bounded")
}

// OpenByChecks caps each check at MaxCheckMembers unless a test lowers it.
func TestCheckMemberCapDefaultsToMaxCheckMembers(t *testing.T) {
	require.Equal(t, MaxCheckMembers, NewCHRepo(nil).checkMembers)
	require.Equal(t, 2, NewCHRepo(nil, WithCheckMemberCap(2)).checkMembers)
}
