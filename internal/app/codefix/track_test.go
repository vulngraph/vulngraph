package codefix

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var mergedAt = testNow.Add(-48 * time.Hour)

// linked returns a world with one open link on PR 7.
func linked(t *testing.T) (*world, string) {
	t.Helper()
	w := newWorld()
	w.addPR(openPR(7, planPath))
	l, err := w.svc.Link(adminAgent(), linkReq())
	require.NoError(t, err)
	w.store.at(l.ID).CreatedAt = testNow.Add(-72 * time.Hour)
	return w, l.ID
}

func (w *world) merge(n int) {
	pr := openPR(n, planPath)
	pr.State, pr.Merged, pr.MergeCommit, pr.MergedAt = "closed", true, "deadbeef", mergedAt
	w.addPR(pr)
}

func (w *world) setFinding(mutate func(f *finding.Finding)) {
	f := w.findings.byID[findingID]
	mutate(&f)
	w.findings.byID[findingID] = f
}

func (w *world) seenAt(t time.Time) {
	a := w.assets.assets[sgID]
	a.LastSeen = t
	w.assets.assets[sgID] = a
}

func TestTrack_MergedThenFixedIsCredited(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = mergedAt.Add(2*time.Hour), finding.ReasonFixed
	})
	w.seenAt(testNow)

	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1, Merged: 1, Fixed: 1}, res)
	l := w.store.at(id)
	assert.Equal(t, PRMerged, l.State)
	assert.Equal(t, "deadbeef", l.MergeCommit)
	assert.True(t, l.MergedAt.Equal(mergedAt))
	assert.Equal(t, OutcomeFixed, l.Outcome)
	assert.False(t, l.Flagged())

	// Idempotent: a fixed link leaves the work list, and a second run changes nothing.
	res, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{}, res)
	assert.Equal(t, OutcomeFixed, w.store.at(id).Outcome)
}

func TestTrack_MergedButTheResourceIsUnchangedIsFlagged(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	w.seenAt(testNow) // seen after the merge and the settle window; the finding is still open

	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1, Merged: 1, Flagged: 1}, res)
	assert.True(t, w.store.at(id).Flagged())

	// A repeat run records nothing new, and keeps polling the flagged link.
	res, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1}, res)
	assert.Equal(t, OutcomeUnchanged, w.store.at(id).Outcome)

	// A later fix replaces the flag.
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = testNow.Add(-time.Hour), finding.ReasonFixed
	})
	res, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Fixed)
	assert.Equal(t, OutcomeFixed, w.store.at(id).Outcome)
}

func TestTrack_WaitsForALaterSyncAndTheSettleWindow(t *testing.T) {
	for name, seen := range map[string]time.Time{
		"the resource was last seen before the merge":       mergedAt.Add(-time.Hour),
		"seen after the merge but inside the settle window": mergedAt.Add(SettleWindow - time.Minute),
	} {
		t.Run(name, func(t *testing.T) {
			w, id := linked(t)
			w.merge(7)
			w.seenAt(seen)
			res, err := w.svc.Track(context.Background(), 0)
			require.NoError(t, err)
			assert.Equal(t, TrackResult{Polled: 1, Merged: 1}, res)
			assert.Equal(t, OutcomeNone, w.store.at(id).Outcome, "an unchanged resource is flagged only after a sync that could have shown the change")
		})
	}
}

func TestTrack_OnlyAFixAfterTheMergeCounts(t *testing.T) {
	for name, mutate := range map[string]func(f *finding.Finding){
		"resolved fixed before the merge": func(f *finding.Finding) {
			f.ResolvedAt, f.ResolutionReason = mergedAt.Add(-time.Hour), finding.ReasonFixed
		},
		"resolved because the resource went": func(f *finding.Finding) {
			f.ResolvedAt, f.ResolutionReason = mergedAt.Add(time.Hour), finding.ReasonResourceGone
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, id := linked(t)
			w.merge(7)
			w.seenAt(testNow)
			w.setFinding(mutate)
			_, err := w.svc.Track(context.Background(), 0)
			require.NoError(t, err)
			assert.Equal(t, OutcomeNone, w.store.at(id).Outcome, "neither credited as fixed by the pull request nor flagged unchanged")
		})
	}
}

func TestTrack_AGoneResourceIsNeitherFixedNorFlagged(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	delete(w.assets.assets, sgID)
	_, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, OutcomeNone, w.store.at(id).Outcome)
}

func TestTrack_OpenAndClosedPullRequests(t *testing.T) {
	w, id := linked(t)
	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1}, res)
	assert.Equal(t, PROpen, w.store.at(id).State)

	pr := openPR(7, planPath)
	pr.State = "closed"
	w.addPR(pr)
	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, PRClosed, w.store.at(id).State)

	res, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1}, res, "a closed pull request is polled again: it may be reopened")

	w.addPR(openPR(7, planPath)) // reopened
	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, PROpen, w.store.at(id).State, "a reopened pull request is seen")
}

func TestTrack_UnreadEvidenceChangesNothing(t *testing.T) {
	w, id := linked(t)
	w.prs.err = ErrUnreadable
	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1, Unread: 1}, res)
	assert.Equal(t, PROpen, w.store.at(id).State)
	assert.Contains(t, w.store.at(id).PollError, "could not be read")

	w.prs.err = nil
	w.merge(7)
	w.seenAt(testNow)
	w.findings.err = errBoom
	res, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Unread, "an unreadable finding is neither a fix nor a flag")
	assert.Equal(t, OutcomeNone, w.store.at(id).Outcome)
}

func TestTrack_Bounds(t *testing.T) {
	w := newWorld()
	for n := 1; n <= 5; n++ {
		w.addPR(openPR(n, planPath))
		w.store.links = append(w.store.links, Link{
			ID: itoa(n), FindingID: "f-" + itoa(n), AssetID: sgID, Repo: repoName, Number: n, State: PROpen, CreatedAt: testNow.Add(-time.Hour),
		})
	}
	// Older than MaxLinkAge: never polled.
	w.store.links = append(w.store.links, Link{ID: "old", FindingID: "f-old", Repo: repoName, Number: 99, State: PROpen, CreatedAt: testNow.Add(-MaxLinkAge - time.Hour)})

	res, err := w.svc.Track(context.Background(), 3)
	require.NoError(t, err)
	assert.Equal(t, 3, res.Polled, "at most limit pull requests are polled")
	assert.Equal(t, 3, w.prs.reads)

	res, err = w.svc.Track(context.Background(), 3)
	require.NoError(t, err)
	assert.Equal(t, 3, res.Polled)
	assert.Equal(t, 2, w.store.polls["4"]+w.store.polls["5"], "the least recently polled go first, so a bounded run reaches every link")
	assert.Zero(t, w.store.polls["old"], "a link past MaxLinkAge is left alone")

	_, err = w.svc.Track(context.Background(), 10_000)
	require.NoError(t, err)
	assert.LessOrEqual(t, w.prs.reads, 3+3+MaxTrackPerRun)
}

func TestLinkFlagged(t *testing.T) {
	assert.True(t, Link{Outcome: OutcomeUnchanged}.Flagged())
	assert.False(t, Link{Outcome: OutcomeFixed}.Flagged())
	assert.False(t, Link{}.Flagged())
}
