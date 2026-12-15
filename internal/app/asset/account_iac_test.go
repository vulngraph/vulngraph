package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type iacRepo struct {
	*fakeRepo
	groups   []IaCGroup
	seen     time.Time
	groupErr error
	seenErr  error
	limits   []int
}

func (r *iacRepo) AccountIaCGroups(_ context.Context, _ string, limit int) ([]IaCGroup, error) {
	r.limits = append(r.limits, limit)
	return r.groups, r.groupErr
}

func (r *iacRepo) AccountNewestSeen(context.Context, string) (time.Time, error) {
	return r.seen, r.seenErr
}

func TestAccountAttribution_ResolvesTeamsPerGroup(t *testing.T) {
	base := newFakeRepo()
	base.assets["acme/infra"] = Asset{ID: "acme/infra", Type: "github_repo", Metadata: map[string]string{
		MetaCodeowners: "* @acme/platform\n/stacks/db/ @acme/data\n",
	}}
	base.assets["acme/bare"] = Asset{ID: "acme/bare", Type: "github_repo", Metadata: map[string]string{MetaCodeownersFile: "absent"}}
	seen := time.Now()
	repo := &iacRepo{fakeRepo: base, seen: seen, groups: []IaCGroup{
		{Repo: "acme/infra", Path: "stacks/db/main.tf", Resources: 30, Samples: []string{"b", "a"}},
		{Repo: "acme/infra", Path: "stacks/net/main.tf", Resources: 10},
		{Repo: "acme/bare", Resources: 5},
		{Repo: "acme/missing", Resources: 2},
	}}
	got, err := NewService(repo).AccountAttribution(context.Background(), "111")
	require.NoError(t, err)

	require.False(t, got.Truncated)
	require.Equal(t, seen, got.NewestSeen)
	var teams []string
	for _, g := range got.Groups {
		teams = append(teams, g.Team)
	}
	require.Equal(t, []string{"data", "platform", "", ""}, teams)
	require.Equal(t, []string{"a", "b"}, got.Groups[0].Samples, "samples are sorted so the answer does not depend on read order")
}

func TestAccountAttribution_TruncatedWhenMoreGroupsThanTheBound(t *testing.T) {
	var groups []IaCGroup
	for i := range MaxAttributionGroups + 1 {
		groups = append(groups, IaCGroup{Repo: fmt.Sprintf("acme/r%d", i), Resources: 1})
	}
	repo := &iacRepo{fakeRepo: newFakeRepo(), groups: groups}
	got, err := NewService(repo).AccountAttribution(context.Background(), "111")
	require.NoError(t, err)
	require.True(t, got.Truncated)
	require.Len(t, got.Groups, MaxAttributionGroups)
	require.Equal(t, []int{MaxAttributionGroups + 1}, repo.limits, "the read asks for one more than the bound to see the overflow")
}

func TestAccountAttribution_FailedReadsAreErrors(t *testing.T) {
	boom := errors.New("boom")
	for name, repo := range map[string]*iacRepo{
		"groups": {fakeRepo: newFakeRepo(), groupErr: boom},
		"seen":   {fakeRepo: newFakeRepo(), seenErr: boom},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewService(repo).AccountAttribution(context.Background(), "111")
			require.ErrorIs(t, err, boom)
		})
	}
	_, err := NewService(&iacRepo{fakeRepo: newFakeRepo()}).AccountAttribution(context.Background(), "")
	require.Error(t, err)
}

func TestAccountIaCQueriesAreBounded(t *testing.T) {
	for name, q := range map[string]string{"groups": accountIaCGroups, "accounts": attributedAccounts} {
		require.NotContains(t, q, "FINAL", name)
		require.Contains(t, q, "argMax(properties, synced_at)", name)
		require.Contains(t, q, "uniqExact(id)", name)
		require.Contains(t, q, "LIMIT ?", name)
		for _, rule := range IaCAttributionRules {
			require.Contains(t, q, "'"+rule+"'", name)
		}
		require.Equal(t, 1, strings.Count(q, "edge_type = 'defined_in'"), name)
	}
}
