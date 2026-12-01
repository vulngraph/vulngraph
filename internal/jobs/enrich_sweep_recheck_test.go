package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
)

type recheckFindings struct {
	byResource map[string][]finding.Finding
	reads      [][]string
	readErr    error
	recorded   map[string][]finding.ObservedRef
	recordErr  error
}

func (f *recheckFindings) ByResourceIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	f.reads = append(f.reads, ids)
	if f.readErr != nil {
		return nil, f.readErr
	}
	var out []finding.Finding
	for _, id := range ids {
		out = append(out, f.byResource[id]...)
	}
	return out, nil
}

func (f *recheckFindings) RecordFindingChanges(_ context.Context, batch string, refs []finding.ObservedRef) error {
	if f.recordErr != nil {
		return f.recordErr
	}
	if f.recorded == nil {
		f.recorded = map[string][]finding.ObservedRef{}
	}
	f.recorded[batch] = refs
	return nil
}

type recheckQueue struct {
	started  []string
	startErr error
}

func (q *recheckQueue) Admit(context.Context, []enrichwork.Input) error { return nil }
func (q *recheckQueue) Start(_ context.Context, batch string) error {
	if q.startErr != nil {
		return q.startErr
	}
	q.started = append(q.started, batch)
	return nil
}
func (q *recheckQueue) Continue(context.Context, *river.Job[EnrichChangesArgs], EnrichChangesArgs, time.Duration) error {
	return nil
}
func (q *recheckQueue) Backfill(context.Context) {}

func TestOfferResourceFindingsOffersEveryOpenFindingOnTheResources(t *testing.T) {
	resolved := finding.Finding{ID: "f-resolved", Source: "aws", ResolvedAt: time.Now()}
	findings := &recheckFindings{byResource: map[string][]finding.Finding{
		"lb-1":  {{ID: "f-1", Source: "aws"}, {ID: "f-2", Source: "trivy"}, resolved},
		"pod-1": {{ID: "f-3", Source: "k8s"}},
	}}
	queue := &recheckQueue{}
	n, err := offerResourceFindings(context.Background(), findings, findings, queue, []string{"lb-1", "pod-1", "no-findings"}, "batch-1")
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.Equal(t, []string{"batch-1"}, queue.started)
	assert.ElementsMatch(t, []finding.ObservedRef{{ID: "f-1", Source: "aws"}, {ID: "f-2", Source: "trivy"}, {ID: "f-3", Source: "k8s"}},
		findings.recorded["batch-1"], "a resolved finding is not rechecked")
}

func TestOfferResourceFindingsReadsInBoundedBatches(t *testing.T) {
	ids := make([]string, recheckResourceBatch+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("r-%d", i)
	}
	findings := &recheckFindings{}
	n, err := offerResourceFindings(context.Background(), findings, findings, &recheckQueue{}, ids, "b")
	require.NoError(t, err)
	assert.Zero(t, n)
	require.Len(t, findings.reads, 2)
	assert.Len(t, findings.reads[0], recheckResourceBatch)
	assert.Len(t, findings.reads[1], 1)
	assert.Empty(t, findings.recorded, "nothing to offer records no batch")
}

// Each failure must reach the caller: it is what makes the sweep walk instead
// of trusting a recheck that did not happen.
func TestOfferResourceFindingsFailsWhenAnyStepDoes(t *testing.T) {
	boom := errors.New("boom")
	open := map[string][]finding.Finding{"lb-1": {{ID: "f-1", Source: "aws"}}}
	cases := map[string]struct {
		findings *recheckFindings
		queue    *recheckQueue
	}{
		"the findings cannot be read":     {&recheckFindings{byResource: open, readErr: boom}, &recheckQueue{}},
		"the batch cannot be recorded":    {&recheckFindings{byResource: open, recordErr: boom}, &recheckQueue{}},
		"the batch job cannot be started": {&recheckFindings{byResource: open}, &recheckQueue{startErr: boom}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := offerResourceFindings(context.Background(), tc.findings, tc.findings, tc.queue, []string{"lb-1"}, "b")
			require.ErrorIs(t, err, boom)
		})
	}
}
