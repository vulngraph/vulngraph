package govern

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
)

// A queue card's key resolves to exactly the findings the card counts: the
// same check under another action class is another cluster.
func TestClusterFindingIDs_ResolvesTheCardsFindings(t *testing.T) {
	pending := fakePending{entries: []reasoncache.Entry{
		{FindingID: "f1", ActionClass: "modify", Outcome: "escalated"},
		{FindingID: "f2", ActionClass: "modify", Outcome: "escalated"},
		{FindingID: "f3", ActionClass: "isolate", Outcome: "escalated"},
	}}
	finds := fakeFindings{byID: map[string]finding.Finding{
		"f1": {ID: "f1", CheckID: "CVE-1"},
		"f2": {ID: "f2", CheckID: "CVE-1"},
		"f3": {ID: "f3", CheckID: "CVE-1"},
	}}
	s := svc(&fakeVerdicts{}, pending, finds, &fakeOutcomes{}, &fakeAudit{})

	ids, complete, err := s.ClusterFindingIDs(context.Background(), "CVE-1|modify")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"f1", "f2"}, ids)
	require.True(t, complete)

	ids, _, err = s.ClusterFindingIDs(context.Background(), "CVE-2|modify")
	require.NoError(t, err)
	require.Empty(t, ids, "no pending cluster: no ids, so the list answers 404")
	ids, _, err = s.ClusterFindingIDs(context.Background(), "no-separator")
	require.NoError(t, err)
	require.Empty(t, ids)
}
