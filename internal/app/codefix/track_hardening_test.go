package codefix

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestTrack_AMergeThatIsNotWhatWasLinkedEarnsNothing(t *testing.T) {
	for name, mutate := range map[string]func(pr *PullRequest){
		"retargeted to another branch": func(pr *PullRequest) { pr.BaseRef = "release/1.0" },
		"rewritten to change other files": func(pr *PullRequest) {
			pr.Files = []string{"docs/readme.md"}
		},
		"the files are cut short and none is the path": func(pr *PullRequest) {
			pr.Files, pr.FilesComplete = []string{"a.tf"}, false
		},
		"now reported in another repo": func(pr *PullRequest) { pr.Repo = "attacker/infra" },
		"at another address":           func(pr *PullRequest) { pr.HTMLURL = "https://ghe.example.com/acme-corp/infra/pull/7" },
	} {
		t.Run(name, func(t *testing.T) {
			w, id := linked(t)
			w.merge(7)
			pr := w.prs.prs[repoName+"#7"]
			mutate(&pr)
			w.prs.prs[repoName+"#7"] = pr
			w.setFinding(func(f *finding.Finding) {
				f.ResolvedAt, f.ResolutionReason = mergedAt.Add(time.Hour), finding.ReasonFixed
			})
			w.seenAt(testNow)

			res, err := w.svc.Track(context.Background(), 0)
			require.NoError(t, err)
			assert.Equal(t, TrackResult{Polled: 1, Refused: 1}, res)
			l := w.store.at(id)
			assert.Equal(t, PROpen, l.State, "a merge that is not the linked change is not recorded as the link's merge")
			assert.True(t, l.MergedAt.IsZero())
			assert.Equal(t, OutcomeNone, l.Outcome, "and earns no credit, however the finding resolved")
			assert.Contains(t, l.PollError, "not what was linked")
		})
	}
}

func TestTrack_TheLinkedBranchIsWhatTheMergeIsHeldTo(t *testing.T) {
	w, id := linked(t)
	require.Equal(t, "main", w.store.at(id).BaseRef, "linking stores the branch the rule applied to")
	w.merge(7)
	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Merged)
	assert.Zero(t, res.Refused)
	assert.Equal(t, PRMerged, w.store.at(id).State)
}

func TestTrack_FilesAreReadOnlyForAMerge(t *testing.T) {
	w, _ := linked(t)
	before := w.prs.fileReads
	_, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, before, w.prs.fileReads, "a poll that sees no merge lists no files")

	w.merge(7)
	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, before+1, w.prs.fileReads, "the merge poll lists them once")

	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, before+1, w.prs.fileReads, "a merged link is not read again")
}

func TestTrack_AMergeWhoseFilesCannotBeReadIsNotRecorded(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	w.prs.filesErr = ErrUnreadable
	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{Polled: 1, Unread: 1}, res)
	assert.Equal(t, PROpen, w.store.at(id).State)
}

func TestTrack_CreditNeedsTheResourceSeenAfterTheMerge(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = mergedAt.Add(time.Hour), finding.ReasonFixed
	})
	w.seenAt(mergedAt.Add(-time.Hour)) // the resource was last seen before the merge
	_, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, OutcomeNone, w.store.at(id).Outcome, "a finding resolved by something else is not the merge's credit before the resource shows the change")

	w.seenAt(mergedAt.Add(time.Minute))
	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, OutcomeFixed, w.store.at(id).Outcome)
}

func TestTrack_OnlyTheLatestMergeIsCredited(t *testing.T) {
	w, first := linked(t)
	w.addPR(openPR(8, planPath))
	l2, err := w.svc.Link(adminAgent(), LinkRequest{PRURL: "https://github.com/acme-corp/infra/pull/8", FindingID: findingID})
	require.NoError(t, err)
	w.store.at(l2.ID).CreatedAt = testNow.Add(-72 * time.Hour)

	w.merge(7)
	pr := openPR(8, planPath)
	pr.State, pr.Merged, pr.MergeCommit, pr.MergedAt = "closed", true, "cafe", mergedAt.Add(time.Hour)
	w.addPR(pr)
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = mergedAt.Add(3*time.Hour), finding.ReasonFixed
	})
	w.seenAt(testNow)

	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, 2, res.Merged)
	assert.Equal(t, 1, res.Fixed)
	assert.Equal(t, OutcomeNone, w.store.at(first).Outcome, "an earlier merge cannot be told apart from the later one")
	assert.Equal(t, OutcomeFixed, w.store.at(l2.ID).Outcome)
}

func TestTrack_AnOpenLinkPastTheWindowSaysItIsNoLongerTracked(t *testing.T) {
	w, id := linked(t)
	w.store.at(id).CreatedAt = testNow.Add(-MaxLinkAge - time.Hour)
	before := w.prs.reads
	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, TrackResult{}, res)
	l := w.store.at(id)
	assert.Equal(t, PROpen, l.State)
	assert.Equal(t, PollErrTrackingStopped, l.PollError, "an open link nobody follows any more must not look open and fine")
	assert.Equal(t, before, w.prs.reads, "it is not polled")

	w2, id2 := linked(t)
	_, err = w2.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Empty(t, w2.store.at(id2).PollError, "a link inside the window is untouched")
}

func TestTrack_AMergeFromBeforeTheFindingExistedEarnsNothing(t *testing.T) {
	for name, mutate := range map[string]func(f *finding.Finding){
		"merged before the finding was first seen": func(f *finding.Finding) { f.FirstDetectedAt = mergedAt.Add(time.Hour) },
		"first seen is not known":                  func(f *finding.Finding) { f.FirstDetectedAt = time.Time{} },
	} {
		for outcome, resolve := range map[string]bool{"fixed": true, "flagged": false} {
			t.Run(name+" "+outcome, func(t *testing.T) {
				w, id := linked(t)
				w.merge(7)
				w.seenAt(testNow)
				w.setFinding(func(f *finding.Finding) {
					mutate(f)
					if resolve {
						f.ResolvedAt, f.ResolutionReason = mergedAt.Add(2*time.Hour), finding.ReasonFixed
					}
				})
				_, err := w.svc.Track(context.Background(), 0)
				require.NoError(t, err)
				assert.Equal(t, OutcomeNone, w.store.at(id).Outcome)
			})
		}
	}
}
