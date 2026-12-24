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
