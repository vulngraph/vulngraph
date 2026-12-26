package jobs

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/testutil/readownwrites"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// A missing row is read as a deleted finding, so every worker read of a
// finding must be consistent: single, grouped, and the batch hydration.
func TestEnrichmentFindingReadsAreConsistent(t *testing.T) {
	var consistent []bool
	reader := batchFindingReader{read: func(ctx context.Context, ids []string) ([]finding.Finding, error) {
		consistent = append(consistent, dbutil.WantsReadOwnWrites(ctx))
		rows := make([]finding.Finding, len(ids))
		for i, id := range ids {
			rows[i] = finding.Finding{ID: id}
		}
		return rows, nil
	}}

	_, err := newEnrichFindingFetcher(reader).Get(context.Background(), "f1")
	require.NoError(t, err)

	batch := &batchEnrichmentProcessor{findings: withSourceReads{reader}}
	_, err = batch.fetch(context.Background(), []enrichwork.Input{{ID: "f2"}})
	require.NoError(t, err)

	require.Equal(t, []bool{true, true}, consistent)
	readownwrites.RequireCalled(t, "enrich_batch.go", "score")
}

type withSourceReads struct{ batchFindingReader }

func (r withSourceReads) BySourceIDs(ctx context.Context, _ string, ids []string) ([]finding.Finding, error) {
	return r.ByIDs(ctx, ids)
}

func (r withSourceReads) ResolutionStates(ctx context.Context, ids []string) (map[string]bool, error) {
	return resolutionStatesOf(r.ByIDs(ctx, ids))
}
