package govern

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

type fakeSupersessions struct {
	superseded map[string]bool
	err        error
}

func (f fakeSupersessions) SupersededOf(context.Context, []string) (map[string]bool, error) {
	return f.superseded, f.err
}

// A re-keyed package's old finding and its successor both wait for a verdict
// until the old one's node departs; the successor carries the decision, so
// the old card would ask the same question twice. It leaves the queue, unless
// the supersessions cannot be read: a duplicate is recoverable, a missing
// card is not.
func TestQueue_HidesASupersededDecision(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "old", ActionClass: "remediate", Summary: "upgrade", Outcome: "escalated"},
		{FindingID: "new", ActionClass: "remediate", Summary: "upgrade", Outcome: "escalated"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"old": {ID: "old", Type: "vulnerable_dependency", CheckID: "CVE-2026-0001", Score: 60, ResourceID: "pkg:deb/debian/x@1"},
		"new": {ID: "new", Type: "vulnerable_dependency", CheckID: "CVE-2026-0001", Score: 60, ResourceID: "pkg:deb/debian/x@1?distro=debian-12"},
	}}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).WithSupersessions(fakeSupersessions{superseded: map[string]bool{"old": true}})
	items, err := queueItemsOf(s.Queue(context.Background(), ""))
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, []string{"new"}, items[0].FindingIDs)

	s = svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{}).WithSupersessions(fakeSupersessions{err: errors.New("postgres unavailable")})
	items, err = queueItemsOf(s.Queue(context.Background(), ""))
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.ElementsMatch(t, []string{"old", "new"}, items[0].FindingIDs)
}
