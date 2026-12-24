package asset

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// A walk that meets sentinels before its budget is spent counts only the
// assets it reports against the budget, so a cut walk always reports exactly
// the budget: the count a renderer reads a budget floor from.
func TestBlastRadius_SentinelsDoNotSpendTheBudget(t *testing.T) {
	repo := newFakeRepo()
	repo.addAsset("seed")
	for i := 0; i < 5; i++ {
		id := "dataclass:" + strconv.Itoa(i)
		repo.assets[id] = Asset{ID: id, Name: id, Type: "data_class"}
		repo.edges["seed"] = append(repo.edges["seed"], Edge{SrcID: "seed", DstID: id, DstType: "data_class", EdgeType: "x"})
	}
	for i := 0; i < maxNodeBudget+50; i++ {
		id := "n" + strconv.Itoa(i)
		repo.addAsset(id)
		repo.link("seed", id, "x")
	}
	br, err := NewService(repo).BlastRadius(context.Background(), "seed", 2)
	require.NoError(t, err)
	require.True(t, br.Truncated)
	require.Len(t, br.Assets, maxNodeBudget+1, "the seed plus exactly the budget, sentinels aside")
	require.Len(t, br.Sentinels, 5)
}

// A sentinel whose edge names another type is still a sentinel by its row,
// as the splits classify it: a walk about to cut counts by the rows, so it
// still reports exactly the budget, and the account summary agrees.
func TestBlastRadius_MislabelledSentinelDoesNotSpendTheBudget(t *testing.T) {
	repo := newFakeRepo()
	repo.addAsset("seed")
	repo.assets["all-secrets"] = Asset{ID: "all-secrets", Name: "all-secrets", Type: "secret_wildcard"}
	repo.edges["seed"] = append(repo.edges["seed"], Edge{SrcID: "seed", DstID: "all-secrets", DstType: "secretsmanager_secret", EdgeType: "x"})
	for i := 0; i < maxNodeBudget+50; i++ {
		id := "n" + strconv.Itoa(i)
		repo.addAsset(id)
		repo.link("seed", id, "x")
	}
	svc := NewService(repo)
	br, err := svc.BlastRadius(context.Background(), "seed", 2)
	require.NoError(t, err)
	require.True(t, br.Truncated)
	require.Len(t, br.Assets, maxNodeBudget+1)
	require.Len(t, br.Sentinels, 1)
	counts, err := svc.BlastRadiusAccounts(context.Background(), "seed", 2)
	require.NoError(t, err)
	require.Equal(t, maxNodeBudget, counts.Total)
}
