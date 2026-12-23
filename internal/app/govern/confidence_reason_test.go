package govern

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// A key with no outcome at all reads as a cold start, one with some history
// as thin, and a failed lookup as unknown, never as a cold start.
func TestQueue_ConfidenceReason(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f1", ActionClass: "modify", Outcome: "escalated"},
		{FindingID: "f2", ActionClass: "modify", Outcome: "escalated"},
		{FindingID: "f3", ActionClass: "isolate", Outcome: "escalated"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "check-cold", ResourceType: "iam_role"},
		"f2": {ID: "f2", CheckID: "check-thin", ResourceType: "iam_user"},
		"f3": {ID: "f3", CheckID: "check-failed", ResourceType: "s3_bucket"},
	}}
	reader := erroringConfidenceReader{failKey: "isolate|s3_bucket", byKey: map[string]memory.Confidence{
		"modify|iam_role": {Band: memory.BandInsufficient},
		"modify|iam_user": {Band: memory.BandInsufficient, EffectiveN: 1, SampleCount: 1},
	}}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).WithConfidence(reader)

	items, err := s.Queue(context.Background(), "")
	require.NoError(t, err)
	byCheck := map[string]QueueItemResponse{}
	for _, it := range NewQueueResponse(items).Items {
		byCheck[it.CheckID] = it
	}
	require.Equal(t, "cold_start", byCheck["check-cold"].ConfidenceReason)
	require.Equal(t, "thin_history", byCheck["check-thin"].ConfidenceReason)
	require.Equal(t, "unknown", byCheck["check-failed"].ConfidenceReason)
}

// Without a confidence reader nothing was looked up, so the reason is unknown.
func TestQueueResponse_ConfidenceReasonUnknownWithoutLookup(t *testing.T) {
	resp := NewQueueResponse([]QueueItem{{ClusterKey: "c|modify", ConfidenceBand: "insufficient"}})
	require.Equal(t, "unknown", resp.Items[0].ConfidenceReason)
}
