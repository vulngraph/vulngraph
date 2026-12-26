package asset

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// countingSeedRepo counts the wide by-id seed reads a walk makes.
type countingSeedRepo struct {
	*fakeRepo
	gets int
}

func (r *countingSeedRepo) GetAsset(ctx context.Context, id string) (Asset, error) {
	r.gets++
	return r.fakeRepo.GetAsset(ctx, id)
}

// A walk from a seed whose current row the caller already holds (an
// enrichment's seed read, WithCurrentRow) does not read it again, and walks
// to the same answer as a walk that reads it.
func TestBlastRadius_HeldSeedRowIsNotReadAgain(t *testing.T) {
	repo := &countingSeedRepo{fakeRepo: newFakeRepo()}
	repo.addAsset("seed")
	repo.addAsset("n1")
	repo.link("seed", "n1", "x")
	svc := NewService(repo)

	read, err := svc.BlastRadiusDir(context.Background(), "seed", 2, DirOut)
	require.NoError(t, err)
	require.Equal(t, 1, repo.gets)

	held, err := svc.BlastRadiusDir(WithCurrentRow(context.Background(), repo.assets["seed"]), "seed", 2, DirOut)
	require.NoError(t, err)
	require.Equal(t, 1, repo.gets, "the held row is the seed")
	require.Equal(t, read, held)

	_, err = svc.BlastRadiusDir(WithCurrentRow(context.Background(), repo.assets["n1"]), "seed", 2, DirOut)
	require.NoError(t, err)
	require.Equal(t, 2, repo.gets, "another asset's row is not the seed's")
}
