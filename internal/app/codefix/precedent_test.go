package codefix

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func TestTrack_ACreditedMergeBecomesAPrecedent(t *testing.T) {
	w, id := linked(t)
	w.addPR(openPR(7, planPath, "modules/net/variables.tf"))
	w.merge(7)
	pr := w.prs.prs[repoName+"#7"]
	pr.Files = []string{planPath, "modules/net/variables.tf"}
	w.prs.prs[repoName+"#7"] = pr
	a := w.assets.assets[sgID]
	a.AccountID = "111122223333"
	w.assets.assets[sgID] = a
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = mergedAt.Add(2*time.Hour), finding.ReasonFixed
	})
	w.seenAt(testNow)

	_, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	require.Equal(t, OutcomeFixed, w.store.at(id).Outcome)
	require.Len(t, w.store.precedents, 1)
	p := w.store.precedents[0]
	assert.Equal(t, Precedent{
		FindingID: findingID, CheckID: checkID, Channel: ChannelPR, AssetID: sgID, AccountID: "111122223333", Repo: repoName, Path: planPath,
		PRURL: prURL, Files: []string{planPath, "modules/net/variables.tf"}, FixedAt: mergedAt, RecordedAt: testNow,
	}, p)
}

func TestTrack_OnlyACreditedMergeIsAPrecedent(t *testing.T) {
	for name, setup := range map[string]func(w *world){
		"a merge whose resource is unchanged": func(w *world) { w.seenAt(testNow) },
		"resolved before the merge": func(w *world) {
			w.seenAt(testNow)
			w.setFinding(func(f *finding.Finding) {
				f.ResolvedAt, f.ResolutionReason = mergedAt.Add(-time.Hour), finding.ReasonFixed
			})
		},
		"resolved because the resource went": func(w *world) {
			w.seenAt(testNow)
			w.setFinding(func(f *finding.Finding) {
				f.ResolvedAt, f.ResolutionReason = mergedAt.Add(time.Hour), finding.ReasonResourceGone
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := linked(t)
			w.merge(7)
			setup(w)
			_, err := w.svc.Track(context.Background(), 0)
			require.NoError(t, err)
			assert.Empty(t, w.store.precedents)
		})
	}
}

func TestTrack_APrecedentThatCannotBeStoredLeavesTheMergeToBeCreditedAgain(t *testing.T) {
	w, id := linked(t)
	w.merge(7)
	w.seenAt(testNow)
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = mergedAt.Add(time.Hour), finding.ReasonFixed
	})
	w.store.precErr = errBoom
	res, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, 1, res.Unread)
	assert.Equal(t, OutcomeNone, w.store.at(id).Outcome, "the credit waits for the precedent, so it is not lost")

	w.store.precErr = nil
	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	assert.Equal(t, OutcomeFixed, w.store.at(id).Outcome)
	assert.Len(t, w.store.precedents, 1)
}

func TestTrack_AFindingFixedOutsideTheFlowIsOutOfBand(t *testing.T) {
	w, id := linked(t)
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = testNow.Add(-time.Hour), finding.ReasonFixed
	})
	_, err := w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	require.Len(t, w.store.precedents, 1)
	assert.Equal(t, ChannelOutOfBand, w.store.precedents[0].Channel)
	assert.Empty(t, w.store.precedents[0].Repo, "nothing was changed in the repo")

	// A pull request credited afterwards replaces it: a stronger channel wins.
	w.merge(7)
	w.store.at(id).State = PROpen
	w.seenAt(testNow)
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = mergedAt.Add(time.Hour), finding.ReasonFixed
	})
	_, err = w.svc.Track(context.Background(), 0)
	require.NoError(t, err)
	require.Len(t, w.store.precedents, 1)
	assert.Equal(t, ChannelPR, w.store.precedents[0].Channel)
}

func TestTrack_NotOutOfBandUnlessItWasFixedAfterTheEngagement(t *testing.T) {
	for name, mutate := range map[string]func(f *finding.Finding){
		"still open": func(f *finding.Finding) {},
		"resolved before the link": func(f *finding.Finding) {
			f.ResolvedAt, f.ResolutionReason = testNow.Add(-100*time.Hour), finding.ReasonFixed
		},
		"the resource went away": func(f *finding.Finding) {
			f.ResolvedAt, f.ResolutionReason = testNow.Add(-time.Hour), finding.ReasonResourceGone
		},
		"a finding with no check id": func(f *finding.Finding) {
			f.CheckID = ""
			f.ResolvedAt, f.ResolutionReason = testNow.Add(-time.Hour), finding.ReasonFixed
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, _ := linked(t)
			w.setFinding(mutate)
			_, err := w.svc.Track(context.Background(), 0)
			require.NoError(t, err)
			assert.Empty(t, w.store.precedents)
		})
	}
}

func executedProposal(id, findingID, action string, at time.Time) agentwork.Proposal {
	return agentwork.Proposal{ID: id, Kind: agentwork.ProposalCloudAction, FindingID: findingID, Action: action, Status: agentwork.StatusExecuted, ExecutedAt: at}
}

func TestRecordExecutorFixes(t *testing.T) {
	executed := testNow.Add(-5 * time.Hour)
	resolve := func(w *world, reason finding.ResolutionReason, at time.Time) {
		w.setFinding(func(f *finding.Finding) { f.ResolvedAt, f.ResolutionReason = at, reason })
	}
	t.Run("an execution the next sync confirms", func(t *testing.T) {
		w := newWorld()
		w.execs.props = []agentwork.Proposal{executedProposal("p1", findingID, "aws.revoke_sg_ingress", executed)}
		resolve(w, finding.ReasonFixed, executed.Add(time.Hour))
		w.seenAt(testNow)
		n, err := w.svc.RecordExecutorFixes(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 1, n)
		require.Len(t, w.store.precedents, 1)
		p := w.store.precedents[0]
		assert.Equal(t, ChannelExecutor, p.Channel)
		assert.Equal(t, "aws.revoke_sg_ingress", p.Action)
		assert.Equal(t, checkID, p.CheckID)
		assert.True(t, p.FixedAt.Equal(executed))
	})
	for name, setup := range map[string]func(w *world){
		"the finding is still open":           func(w *world) { w.seenAt(testNow) },
		"the finding resolved before the run": func(w *world) { resolve(w, finding.ReasonFixed, executed.Add(-time.Hour)); w.seenAt(testNow) },
		"the resource was not seen again": func(w *world) {
			resolve(w, finding.ReasonFixed, executed.Add(time.Hour))
			w.seenAt(executed.Add(-time.Hour))
		},
		"it resolved for another reason": func(w *world) { resolve(w, finding.ReasonResourceGone, executed.Add(time.Hour)); w.seenAt(testNow) },
		"a pull request already credited": func(w *world) {
			resolve(w, finding.ReasonFixed, executed.Add(time.Hour))
			w.seenAt(testNow)
			w.store.precedents = []Precedent{{FindingID: findingID, CheckID: checkID, Channel: ChannelPR, FixedAt: testNow}}
		},
	} {
		t.Run("not recorded: "+name, func(t *testing.T) {
			w := newWorld()
			w.execs.props = []agentwork.Proposal{executedProposal("p1", findingID, "x", executed)}
			setup(w)
			before := append([]Precedent(nil), w.store.precedents...)
			n, err := w.svc.RecordExecutorFixes(context.Background())
			require.NoError(t, err)
			assert.Zero(t, n)
			assert.Equal(t, before, w.store.precedents)
		})
	}
	t.Run("a code fix proposal runs nothing, so it is not an execution", func(t *testing.T) {
		w := newWorld()
		p := executedProposal("p1", findingID, "x", executed)
		p.Kind = agentwork.ProposalCodeFix
		w.execs.props = []agentwork.Proposal{p}
		resolve(w, finding.ReasonFixed, executed.Add(time.Hour))
		w.seenAt(testNow)
		n, err := w.svc.RecordExecutorFixes(context.Background())
		require.NoError(t, err)
		assert.Zero(t, n)
	})
	t.Run("no source of executions", func(t *testing.T) {
		w := newWorld()
		w.svc.WithExecutions(nil)
		n, err := w.svc.RecordExecutorFixes(context.Background())
		require.NoError(t, err)
		assert.Zero(t, n)
	})
	t.Run("an unreadable source is an error, not a quiet nothing", func(t *testing.T) {
		w := newWorld()
		w.execs.err = errBoom
		_, err := w.svc.RecordExecutorFixes(context.Background())
		require.ErrorIs(t, err, errBoom)
	})
}

func prec(finding, channel, repo, path string, at time.Time) Precedent {
	return Precedent{FindingID: finding, CheckID: checkID, Channel: channel, Repo: repo, Path: path, AccountID: "111", FixedAt: at}
}

func TestPrecedentsFor_RanksByRepoAndPathAndShowsAtMostThree(t *testing.T) {
	w := newWorld()
	now := testNow
	w.store.precedents = []Precedent{
		prec("f1", ChannelPR, "acme-corp/other", "modules/net/main.tf", now.Add(-1*time.Hour)),
		prec("f2", ChannelPR, repoName, "modules/db/main.tf", now.Add(-2*time.Hour)),
		prec("f3", ChannelPR, repoName, "modules/net/old.tf", now.Add(-3*time.Hour)),
		prec("f4", ChannelPR, "acme-corp/other", "x.tf", now.Add(-4*time.Hour)),
		prec("f5", ChannelExecutor, "", "", now.Add(-5*time.Hour)),
		{FindingID: "f6", CheckID: "another-check", Channel: ChannelPR, FixedAt: now},
	}
	set := w.svc.PrecedentsFor(context.Background(), checkID, repoName, planPath)
	require.True(t, set.Known)
	require.Len(t, set.Items, MaxPrecedents)
	assert.Equal(t, []string{"f3", "f2", "f1"}, []string{set.Items[0].FindingID, set.Items[1].FindingID, set.Items[2].FindingID},
		"the same repo and the closest path first, then the most recent")
	assert.True(t, set.Items[0].SameRepo)
	assert.False(t, set.Items[2].SameRepo)
	assert.Equal(t, []ChannelCount{{ChannelPR, 4}, {ChannelExecutor, 1}}, set.Channels, "how the check's fixes split, most common first")
	assert.False(t, set.ScopeLimited)
}

func TestPrecedentsFor_UnknownIsNeverNone(t *testing.T) {
	w := newWorld()
	set := w.svc.PrecedentsFor(context.Background(), checkID, "", "")
	assert.True(t, set.Known, "read fine, and nothing recorded")
	assert.Empty(t, set.Items)

	w.store.precErr = errBoom
	set = w.svc.PrecedentsFor(context.Background(), checkID, "", "")
	assert.False(t, set.Known, "an unreadable store is not 'no precedent'")
	assert.NotEmpty(t, set.Reason)
	assert.Empty(t, set.Items)
	assert.NotContains(t, set.Reason, "boom")

	set = w.svc.PrecedentsFor(context.Background(), "", "", "")
	assert.False(t, set.Known, "a finding with no check id has nothing to look up by")
}

func TestPrecedentsFor_ACredentialLimitedToSomeAccountsSeesOnlyWhatIsItsOwn(t *testing.T) {
	w := newWorld()
	mine, other := prec("f1", ChannelExecutor, "", "", testNow.Add(-time.Hour)), prec("f2", ChannelExecutor, "", "", testNow.Add(-2*time.Hour))
	mine.AccountID, other.AccountID = "111", "999"
	pr := prec("f3", ChannelPR, repoName, planPath, testNow.Add(-3*time.Hour))
	pr.AccountID = "111"
	w.store.precedents = []Precedent{mine, other, pr}

	scope, _ := estatescope.New([]string{"111"})
	set := w.svc.PrecedentsFor(estatescope.With(context.Background(), scope), checkID, repoName, planPath)
	require.True(t, set.Known)
	require.Len(t, set.Items, 1)
	assert.Equal(t, "f1", set.Items[0].FindingID, "another account's precedent and any pull request (a repo belongs to no account) are withheld")
	assert.True(t, set.ScopeLimited, "and it is said that something was")
	assert.Equal(t, []ChannelCount{{ChannelExecutor, 1}}, set.Channels, "the split counts only what is visible")

	all := w.svc.PrecedentsFor(context.Background(), checkID, "", "")
	assert.Len(t, all.Items, 3)
	assert.False(t, all.ScopeLimited)
}

func TestPrecedentsFor_OldOnesDoNotCount(t *testing.T) {
	w := newWorld()
	w.store.precedents = []Precedent{prec("f1", ChannelPR, repoName, planPath, testNow.Add(-PrecedentWindow-time.Hour))}
	set := w.svc.PrecedentsFor(context.Background(), checkID, "", "")
	assert.True(t, set.Known)
	assert.Empty(t, set.Items)
}

func TestSharedDirs(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"modules/net/main.tf", "modules/net/main.tf", 3}, {"modules/net/a.tf", "modules/net/b.tf", 2}, {"modules/net", "modules/db", 1},
		{"a.tf", "b.tf", 0}, {"", "x", 0}, {"/", "/", 0},
	} {
		assert.Equal(t, tc.want, sharedDirs(tc.a, tc.b), "%q %q", tc.a, tc.b)
	}
}

func TestClipFiles(t *testing.T) {
	many := make([]string, maxPrecedentFiles+10)
	for i := range many {
		many[i] = "f"
	}
	assert.Len(t, clipFiles(many), maxPrecedentFiles)
	assert.Len(t, clipFiles([]string{string(make([]byte, 1000))}[0:1])[0], maxFileLen)
	assert.Empty(t, clipFiles(nil))
}

func TestPrecedentsFor_AScopedSplitIsNotCutByThePoolAndSaysWhatIsHidden(t *testing.T) {
	w := newWorld()
	// Sixty newer precedents in another account, and five older ones in the caller's.
	for i := 0; i < 60; i++ {
		p := prec(fmt.Sprintf("other-%d", i), ChannelExecutor, "", "", testNow.Add(-time.Duration(i+1)*time.Minute))
		p.AccountID = "999"
		w.store.precedents = append(w.store.precedents, p)
	}
	for i := 0; i < 5; i++ {
		w.store.precedents = append(w.store.precedents, prec(fmt.Sprintf("mine-%d", i), ChannelOutOfBand, "", "", testNow.Add(-time.Duration(i+1)*time.Hour)))
	}
	scope, _ := estatescope.New([]string{"111"})
	set := w.svc.PrecedentsFor(estatescope.With(context.Background(), scope), checkID, "", "")
	require.True(t, set.Known)
	assert.Len(t, set.Items, MaxPrecedents, "the caller's own are found though sixty others are newer")
	assert.Equal(t, []ChannelCount{{ChannelOutOfBand, 5}}, set.Channels, "the split is counted over everything visible, not over a page of rows")
	assert.True(t, set.ScopeLimited, "and what is hidden is said to be")

	full := w.svc.PrecedentsFor(context.Background(), checkID, "", "")
	assert.False(t, full.ScopeLimited)
	assert.Equal(t, 65, full.Channels[0].N+full.Channels[1].N)

	own := newWorld()
	own.store.precedents = []Precedent{prec("f1", ChannelOutOfBand, "", "", testNow.Add(-time.Hour))}
	set = own.svc.PrecedentsFor(estatescope.With(context.Background(), scope), checkID, "", "")
	assert.False(t, set.ScopeLimited, "nothing hidden, nothing said")
}

func TestRecordExecutorFixes_CountsAFindingOnce(t *testing.T) {
	w := newWorld()
	first, second := testNow.Add(-5*time.Hour), testNow.Add(-4*time.Hour)
	w.execs.props = []agentwork.Proposal{executedProposal("p2", findingID, "b", second), executedProposal("p1", findingID, "a", first)}
	w.setFinding(func(f *finding.Finding) {
		f.ResolvedAt, f.ResolutionReason = second.Add(time.Hour), finding.ReasonFixed
	})
	w.seenAt(testNow)
	n, err := w.svc.RecordExecutorFixes(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n, "two executions of one finding are one fix")
	require.Len(t, w.store.precedents, 1)
	assert.Equal(t, "b", w.store.precedents[0].Action, "the latest execution is the one recorded")
}
