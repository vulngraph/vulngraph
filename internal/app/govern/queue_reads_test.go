package govern

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// countingConfidence records the most lookups it saw in flight, fails one
// key and panics on another.
type countingConfidence struct {
	inFlight, peak atomic.Int32
	mu             sync.Mutex
	asked          []string
}

func (c *countingConfidence) Confidence(_ context.Context, actionClass, assetType string) (memory.Confidence, error) {
	n := c.inFlight.Add(1)
	defer c.inFlight.Add(-1)
	for p := c.peak.Load(); n > p && !c.peak.CompareAndSwap(p, n); p = c.peak.Load() {
	}
	c.mu.Lock()
	c.asked = append(c.asked, actionClass+"|"+assetType)
	c.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	switch assetType {
	case "type-fails":
		return memory.Confidence{}, errors.New("pg down")
	case "type-panics":
		panic("bad row")
	}
	return memory.Confidence{EffectiveN: 1, SampleCount: 1, Band: memory.BandInsufficient}, nil
}

// Every keyed lookup runs once, at most confidenceLookups at a time; a failed
// or panicking one is unknown, and a key with no resource type is never asked.
func TestLookupConfidence_BoundedAndUnknownOnFailure(t *testing.T) {
	keys := map[confKey]int{
		{"modify", "type-fails"}:  1,
		{"modify", "type-panics"}: 1,
		{"modify", ""}:            1,
	}
	for i := range 3 * confidenceLookups {
		keys[confKey{"modify", fmt.Sprintf("type-%d", i)}] = 1
	}
	conf := &countingConfidence{}
	s := svc(&fakeVerdicts{}, fakePending{}, fakeFindings{}, &fakeOutcomes{}, &fakeAudit{}).WithConfidence(conf)

	got := s.lookupConfidence(context.Background(), keys)

	require.Len(t, conf.asked, len(keys)-1, "one lookup per keyed key")
	require.NotContains(t, conf.asked, "modify|")
	require.LessOrEqual(t, conf.peak.Load(), int32(confidenceLookups))
	require.Greater(t, conf.peak.Load(), int32(1), "the lookups overlap")
	require.False(t, got[confKey{"modify", "type-fails"}].ok)
	require.False(t, got[confKey{"modify", "type-panics"}].ok)
	require.True(t, got[confKey{"modify", "type-0"}].ok)
	require.NotContains(t, got, confKey{"modify", ""})
}

// askingVerdicts records which findings the queue asked verdicts for.
type askingVerdicts struct {
	fakeVerdicts
	asked []string
}

func (v *askingVerdicts) ResolvedFingerprints(ctx context.Context, ids []string) (map[string]string, error) {
	v.asked = append([]string(nil), ids...)
	return v.fakeVerdicts.ResolvedFingerprints(ctx, ids)
}

// The queue asks for the verdicts of its pending findings only, and a
// finding resolved at its current fingerprint stays out.
func TestQueue_AsksVerdictsForThePendingFindings(t *testing.T) {
	v := &askingVerdicts{fakeVerdicts: fakeVerdicts{resolved: map[string]string{"f1": "fp1", "elsewhere": "x"}}}
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f1", Fingerprint: "fp1", ActionClass: "modify", Outcome: "parked_for_approval"},
		{FindingID: "f2", Fingerprint: "fp2", ActionClass: "modify", Outcome: "parked_for_approval"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "c"}, "f2": {ID: "f2", CheckID: "c"},
	}}
	items, err := queueItemsOf(svc(v, pending, finds, &fakeOutcomes{}, &fakeAudit{}).Queue(context.Background(), ""))
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"f1", "f2"}, v.asked)
	require.Len(t, items, 1)
	require.Equal(t, []string{"f2"}, items[0].FindingIDs)
}

// failingPolicy cannot be read.
type failingPolicy struct{}

func (failingPolicy) Get(context.Context) (PolicySnapshot, error) {
	return PolicySnapshot{}, errors.New("pg down")
}

// An unreadable policy leaves every item with its cached outcome, and a
// failed findings read fails the queue.
func TestQueue_PolicyFailsOpenFindingsFailClosed(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{makeEntry("f1", "isolate", "high", 0.9)}}
	finds := fakeFindings{byID: map[string]finding.Finding{"f1": {ID: "f1", CheckID: "c"}}}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{})
	s.WithPolicy(failingPolicy{})
	items, err := queueItemsOf(s.Queue(context.Background(), ""))
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, "parked_for_approval", items[0].Outcome)

	failing := svc(&fakeVerdicts{}, pending, erroringFindings{}, &fakeOutcomes{}, &fakeAudit{})
	_, err = failing.Queue(context.Background(), "")
	require.ErrorContains(t, err, "clickhouse down")
}

type erroringFindings struct{}

func (erroringFindings) ByIDs(context.Context, []string) ([]finding.Finding, error) {
	return nil, errors.New("clickhouse down")
}
