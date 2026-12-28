package respond

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// A package re-keyed under its distro release raises the same check under a
// new id, and the carry-over copies the old finding's decision and verdict to
// it. Fingerprinted under its own id, the copy never matched: every re-keyed
// finding was reasoned, recorded and sent again, and its verdict unbound. The
// first decide after the carry reuses the plan and records nothing.
func TestDecide_RekeyedFindingReusesTheCarriedPlan(t *testing.T) {
	const check = "CVE-2026-0001"
	legacy := "pkg:deb/debian/libexample1@1.0-1+deb12u1"
	qualified := legacy + "?distro=debian-12"
	old := finding.Finding{ID: dbutil.DeterministicID(check, legacy), Source: "supply_chain", Type: "vulnerable_dependency",
		ResourceType: "package", ResourceID: legacy, CheckID: check, ScoreBand: "high"}
	fresh := old
	fresh.ID, fresh.ResourceID = dbutil.DeterministicID(check, qualified), qualified

	cache, audit, notifier := newFakeCache(), &fakeAudit{}, &fakeNotifier{}
	rsn := &flipReasoner{}
	_, err := escalatingSvc(rsn, cache, pods("pod-a"), audit, notifier).Decide(context.Background(), old)
	require.NoError(t, err)
	require.Equal(t, 1, rsn.n)
	sentBefore := notifier.calls

	// The carry-over: the reasoning row copied under the new id.
	carried := cache.entries[old.ID]
	carried.FindingID = fresh.ID
	cache.entries[fresh.ID] = carried

	_, err = escalatingSvc(rsn, cache, pods("pod-a"), audit, notifier).Decide(context.Background(), fresh)
	require.NoError(t, err)
	require.Equal(t, 1, rsn.n, "the carried plan is reused: no model call")
	require.Len(t, audit.events, 1, "no new decision is recorded")
	require.Equal(t, sentBefore, notifier.calls, "nothing is sent again")
	require.Equal(t, cache.entries[old.ID].Binding(), cache.entries[fresh.ID].Binding(),
		"a verdict stored with the old binding still binds the new finding")

	// The fingerprint of any other finding is its own.
	br, err := pods("pod-a").BlastRadius(context.Background(), old.ResourceID, 0)
	require.NoError(t, err)
	in := fingerprintInput(old, br, ContextPack{}, memberFacts{})
	require.Equal(t, old.ID, in.FindingID)
	br, err = pods("pod-a").BlastRadius(context.Background(), fresh.ResourceID, 0)
	require.NoError(t, err)
	in = fingerprintInput(fresh, br, ContextPack{}, memberFacts{})
	require.Equal(t, old.ID, in.FindingID, "a re-keyed finding fingerprints its predecessor's identity")
	require.Equal(t, legacy, in.SeedID)
	require.Contains(t, in.BlastAssetIDs, legacy)
	require.NotContains(t, in.BlastAssetIDs, qualified)

	// A member whose facts were unread counts by id, which is the stable one.
	mapped := stableIdentity(fresh, reasoncache.FingerprintInput{BlastKinds: []string{"id=" + qualified, "id=pod-a"}})
	require.Equal(t, []string{"id=" + legacy, "id=pod-a"}, mapped.BlastKinds)
}
