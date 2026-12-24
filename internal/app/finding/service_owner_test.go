package finding

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type stubOwnerConfig struct {
	cfg asset.OwnerConfig
	err error
}

func (s stubOwnerConfig) OwnerConfig(context.Context) (asset.OwnerConfig, error) { return s.cfg, s.err }

func securityGroup() stubOwnerConfig {
	return stubOwnerConfig{cfg: asset.OwnerConfig{Aliases: asset.NewOwnerAliases([]asset.OwnerAliasGroup{
		{Canonical: "product-security", Aliases: []string{"prodsec", "security"}},
	})}}
}

// An owner filter carrying its alias group matches the stored owner by its
// fold key, so every label of the team (and an email without its domain)
// selects the same findings.
func TestRoutingHaving_OwnerAliasGroup(t *testing.T) {
	got, args := routingHaving(Filter{Owner: "prodsec", OwnerIn: []string{"prodsec", "product-security"}})
	require.Equal(t, " HAVING splitByChar('@', argMax(owner_team, enriched_at))[1] IN (?, ?)", got)
	require.Equal(t, []any{"prodsec", "product-security"}, args)
	match, margs := rankedMatch(Filter{Owner: "prodsec", OwnerIn: []string{"prodsec"}})
	require.Equal(t, "splitByChar('@', owner_team)[1] IN (?)", match)
	require.Equal(t, []any{"prodsec"}, margs)
}

func TestList_OwnerFilterCarriesTheAliasGroup(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo).WithOwnerConfig(securityGroup())
	_, err := svc.List(context.Background(), Filter{Owner: "security"})
	require.NoError(t, err)
	require.Equal(t, []string{"prodsec", "product-security", "security"}, repo.filter.OwnerIn)

	_, err = svc.List(context.Background(), Filter{Owner: OwnerUnowned})
	require.NoError(t, err)
	require.Empty(t, repo.filter.OwnerIn, "unowned reads the owner source, not a team")

	_, err = NewService(repo).List(context.Background(), Filter{Owner: "jane.doe@example.com"})
	require.NoError(t, err)
	require.Equal(t, []string{"jane.doe"}, repo.filter.OwnerIn, "an email matches without its domain")
}

func TestList_OwnerConfigFailureIsAnError(t *testing.T) {
	svc := NewService(&fakeRepo{}).WithOwnerConfig(stubOwnerConfig{err: errors.New("postgres down")})
	_, err := svc.List(context.Background(), Filter{Owner: "security"})
	require.Error(t, err)
}

func TestFoldOwners(t *testing.T) {
	svc := NewService(&fakeRepo{}).WithOwnerConfig(securityGroup())
	shared := map[string]int{"prodsec": 3, "security": 2, "payments": 4, OwnerUnowned: 9, "": 1}
	got := svc.foldOwners(context.Background(), Summary{ByOwner: shared})
	require.Equal(t, map[string]int{"product-security": 5, "payments": 4, OwnerUnowned: 9, "": 1}, got.ByOwner)
	require.Equal(t, 3, shared["prodsec"], "the shared snapshot is not mutated")

	failing := NewService(&fakeRepo{}).WithOwnerConfig(stubOwnerConfig{err: errors.New("down")})
	require.Equal(t, shared, failing.foldOwners(context.Background(), Summary{ByOwner: shared}).ByOwner)
}
