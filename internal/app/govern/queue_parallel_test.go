package govern

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

type overlappingPending struct {
	fakePending
	started chan struct{}
}

func (p overlappingPending) CountPending(ctx context.Context) (map[string]int, error) {
	close(p.started)
	return p.fakePending.CountPending(ctx)
}

func (p overlappingPending) ListPending(ctx context.Context, q reasoncache.PendingQuery) ([]reasoncache.Entry, error) {
	select {
	case <-p.started:
		return p.fakePending.ListPending(ctx, q)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestQueueStartsCountAlongsideScan(t *testing.T) {
	p, f := openDecisions(pendingScanLimit + 1)
	s := svc(&fakeVerdicts{}, overlappingPending{p, make(chan struct{})}, f, &fakeOutcomes{}, &fakeAudit{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q, err := s.Queue(ctx, "")
	require.NoError(t, err)
	require.Equal(t, pendingScanLimit, q.DecisionsRead)
	require.Equal(t, pendingScanLimit+1, q.DecisionsTotal)
	require.True(t, q.Truncated())
	require.NotEmpty(t, q.NextScanCursor)
}

type overlappingFindings struct {
	fakeFindings
	started <-chan struct{}
}

func (f overlappingFindings) ByIDs(ctx context.Context, ids []string) ([]finding.Finding, error) {
	select {
	case <-f.started:
		return f.fakeFindings.ByIDs(ctx, ids)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type overlappingSupersessions struct{ started chan struct{} }

func (s overlappingSupersessions) SupersededOf(_ context.Context, _ []string) (map[string]bool, error) {
	close(s.started)
	return map[string]bool{"f0": true}, nil
}

func TestQueueStartsSupersessionsAlongsideFindings(t *testing.T) {
	p, f := openDecisions(2)
	started := make(chan struct{})
	s := svc(&fakeVerdicts{}, p, overlappingFindings{f, started}, &fakeOutcomes{}, &fakeAudit{}).
		WithSupersessions(overlappingSupersessions{started})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q, err := s.Queue(ctx, "")
	require.NoError(t, err)
	require.Equal(t, 2, q.DecisionsRead)
	require.False(t, q.Truncated())
	require.Len(t, q.Items, 1)
	require.Equal(t, []string{"f1"}, q.Items[0].FindingIDs)
}
