package finding

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/testutil/readownwrites"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

type consistencyRepo struct {
	*fakeRepo
	byIDsConsistent []bool
}

func (r *consistencyRepo) ByIDs(ctx context.Context, ids []string) ([]Finding, error) {
	r.byIDsConsistent = append(r.byIDsConsistent, dbutil.WantsReadOwnWrites(ctx))
	return r.fakeRepo.ByIDs(ctx, ids)
}

// Resolve writes the re-read row back as the newest version, so a stale read
// would revert whatever a sync recorded since.
func TestResolveRereadsConsistently(t *testing.T) {
	repo := &consistencyRepo{fakeRepo: &fakeRepo{stored: []Finding{{ID: "f1", ResourceID: "r1"}}}}
	err := NewService(repo).Resolve(context.Background(), []Finding{{ID: "f1", ResourceID: "r1"}}, ReasonFixed)
	require.NoError(t, err)
	require.Equal(t, []bool{true}, repo.byIDsConsistent)
}

func TestObservationBatchReadsAreConsistent(t *testing.T) {
	for _, name := range []string{"ChangesPage", "RecordPeerChanges"} {
		readownwrites.RequireCalled(t, "repo_observation.go", name)
	}
}
