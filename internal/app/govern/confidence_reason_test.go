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

	items, err := queueItemsOf(s.Queue(context.Background(), ""))
	require.NoError(t, err)
	byCheck := map[string]QueueItemResponse{}
	for _, it := range queueResponseOf(items).Items {
		byCheck[it.CheckID] = it
	}
	require.Equal(t, "cold_start", byCheck["check-cold"].ConfidenceReason)
	require.Equal(t, "thin_history", byCheck["check-thin"].ConfidenceReason)
	require.Equal(t, "unknown", byCheck["check-failed"].ConfidenceReason)
}

// Without a confidence reader nothing was looked up, so the reason is unknown.
func TestQueueResponse_ConfidenceReasonUnknownWithoutLookup(t *testing.T) {
	resp := queueResponseOf([]QueueItem{{ClusterKey: "c|modify", ConfidenceBand: "insufficient"}})
	require.Equal(t, "unknown", resp.Items[0].ConfidenceReason)
}

// A cluster whose findings carry no resource type has no confidence key. The
// ledger would answer cold start for ("modify", ""), as memory.Service does
// for any key with no outcomes, but the resource type is unknown, so the
// confidence must be too. (A finding gone from the store leaves the queue.)
func TestQueue_UnresolvedResourceTypeIsUnknownNotColdStart(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f-untyped-1", ActionClass: "modify", Outcome: "escalated"},
		{FindingID: "f-untyped", ActionClass: "isolate", Outcome: "escalated"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f-untyped-1": {ID: "f-untyped-1", CheckID: "check-untyped-1"},
		"f-untyped":   {ID: "f-untyped", CheckID: "check-untyped"},
	}}
	reader := erroringConfidenceReader{byKey: map[string]memory.Confidence{
		"modify|":  {Band: memory.BandInsufficient},
		"isolate|": {Band: memory.BandInsufficient},
	}}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).WithConfidence(reader)

	items, err := queueItemsOf(s.Queue(context.Background(), ""))
	require.NoError(t, err)
	require.Len(t, items, 2)
	for _, it := range items {
		require.False(t, it.ConfidenceKnown, "cluster %s", it.ClusterKey)
	}
	for _, it := range queueResponseOf(items).Items {
		require.Equal(t, "unknown", it.ConfidenceReason, "cluster %s", it.ClusterKey)
	}
}

// A reason on an item whose lookup is not known is not trusted.
func TestQueueResponse_ReasonWithoutKnownConfidenceIsUnknown(t *testing.T) {
	resp := queueResponseOf([]QueueItem{{ClusterKey: "c|modify", ConfidenceBand: "insufficient", ConfidenceReason: "cold_start"}})
	require.Equal(t, "unknown", resp.Items[0].ConfidenceReason)
}

// A plan recorded with model markup in its summary is shown without it.
func TestQueueResponse_SummaryWithoutModelMarkup(t *testing.T) {
	resp := queueResponseOf([]QueueItem{{ClusterKey: "c|remediate", Summary: "Upgrade proxy-addr to 2.0.8.”}<br>"}})
	require.Equal(t, "Upgrade proxy-addr to 2.0.8.", resp.Items[0].Summary)
}
