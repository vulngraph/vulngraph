package codefix

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

func TestPathCovers(t *testing.T) {
	for _, tc := range []struct {
		planned, file string
		want          bool
	}{
		{"modules/net/main.tf", "modules/net/main.tf", true},
		{"modules/net", "modules/net/main.tf", true},
		{"./modules/net/", "modules/net/main.tf", true},
		{"modules/net", "modules/network/main.tf", false},
		{"modules/net/main.tf", "modules/net/main.tf.bak", false},
		{"", "anything.tf", false},
		{"/", "anything.tf", false},
		{"./", "anything.tf", false},
		{".", "anything.tf", false},
		{"a/../..", "anything.tf", false},
	} {
		assert.Equal(t, tc.want, pathCovers(tc.planned, tc.file), "%q covers %q", tc.planned, tc.file)
	}
}

func TestPlan_APathThatNamesTheWholeRepoIsNoTarget(t *testing.T) {
	for _, path := range []string{"/", "./", ".", "a/../.."} {
		t.Run("graph "+path, func(t *testing.T) {
			w := newWorld()
			w.assets.fix.Repos[0].Path = path
			p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
			require.NoError(t, err)
			assert.True(t, p.Abstain, "a path that is the repo itself would let one approval cover any change")
			assert.Empty(t, p.Target.Path)
		})
		t.Run("declared "+path, func(t *testing.T) {
			w := newWorld()
			w.assets.fix.Repos = nil
			w.knowledge.k = &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{declaredClaim(note.RelationDeploysFrom, repoName, path, note.UseAnswer)}}
			p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
			require.NoError(t, err)
			assert.True(t, p.Abstain)
		})
	}
}

func TestPlan_ThePathIsNormalised(t *testing.T) {
	w := newWorld()
	w.assets.fix.Repos[0].Path = "./modules//net/main.tf"
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.False(t, p.Abstain)
	assert.Equal(t, planPath, p.Target.Path)
	assert.True(t, p.Sources[0].Chosen)
}

func TestPlan_StaleRepoInventoryIsNotRelied(t *testing.T) {
	for name, tc := range map[string]struct {
		seen     time.Time
		interval time.Duration
		stale    bool
	}{
		"synced a moment ago":              {testNow.Add(-time.Minute), 0, false},
		"exactly twice the default":        {testNow.Add(-StaleSyncFactor * DefaultSyncInterval), 0, false},
		"older than twice the default":     {testNow.Add(-StaleSyncFactor*DefaultSyncInterval - time.Minute), 0, true},
		"never seen":                       {time.Time{}, 0, true},
		"a configured interval sets bound": {testNow.Add(-2*time.Hour - time.Minute), 30 * time.Minute, true},
		"within a longer configured bound": {testNow.Add(-5 * time.Hour), 3 * time.Hour, false},
		"beyond a longer configured bound": {testNow.Add(-6*time.Hour - time.Minute), 3 * time.Hour, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			a := w.assets.assets[repoName]
			a.LastSeen = tc.seen
			w.assets.assets[repoName] = a
			w.svc.WithSyncInterval(tc.interval)
			p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
			require.NoError(t, err)
			require.False(t, p.Abstain)
			if !tc.stale {
				assert.Equal(t, GatePRReview, p.Gate.Kind)
				assert.Equal(t, "main", p.DefaultBranch)
				return
			}
			assert.Equal(t, GateVulngraphApproval, p.Gate.Kind, "a review rule from an old sync does not open the gate")
			assert.Contains(t, p.Gate.Reason, "last synced")
			assert.Empty(t, p.DefaultBranch, "the default branch of an old sync is not relied on")
			assert.Empty(t, p.Reviewers)
			assert.Equal(t, asset.CodeownersUnknown, p.CodeownersState)
			assert.Equal(t, asset.ReviewUnknown, p.Review.State)
		})
	}
}

func TestLink_StaleRepoInventoryLinksNothing(t *testing.T) {
	w := newWorld()
	w.addPR(openPR(7, planPath))
	a := w.assets.assets[repoName]
	a.LastSeen = testNow.Add(-24 * time.Hour)
	w.assets.assets[repoName] = a
	_, err := w.svc.Link(adminAgent(), linkReq())
	require.ErrorIs(t, err, ErrRefused)
	assert.Empty(t, w.store.links)
}

// approvalWorld is an unprotected repo, so the plan needs a person's approval,
// with the approved proposal stored and a pull request opened after it.
func approvalWorld(mutate func(p *agentwork.Proposal)) (*world, LinkRequest) {
	w := newWorld()
	w.unprotect()
	w.addPR(openPR(7, planPath))
	p := approvedProposal("key:k1")
	if mutate != nil {
		mutate(&p)
	}
	w.proposals.byID[p.ID] = p
	return w, LinkRequest{PRURL: prURL, ProposalID: p.ID}
}

func TestLink_UnderAnApprovalThePullRequestMustPostdateIt(t *testing.T) {
	t.Run("opened after the decision links, and its opening is stored", func(t *testing.T) {
		w, req := approvalWorld(nil)
		l, err := w.svc.Link(adminAgent(), req)
		require.NoError(t, err)
		assert.True(t, l.PRCreatedAt.Equal(testNow.Add(-3*time.Hour)))
		assert.Equal(t, "fix-bot", l.PRAuthor)
		assert.Equal(t, "main", l.BaseRef)
	})
	for name, mutate := range map[string]func(pr *PullRequest){
		"opened before the approval": func(pr *PullRequest) { pr.CreatedAt = decidedAt.Add(-time.Minute) },
		"opening time unknown":       func(pr *PullRequest) { pr.CreatedAt = time.Time{} },
		"already merged": func(pr *PullRequest) {
			pr.State, pr.Merged, pr.MergedAt = "closed", true, testNow.Add(-time.Hour)
		},
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			w, req := approvalWorld(nil)
			pr := openPR(7, planPath)
			mutate(&pr)
			w.addPR(pr)
			_, err := w.svc.Link(adminAgent(), req)
			require.ErrorIs(t, err, ErrRefused)
			assert.Empty(t, w.store.links)
		})
	}
	t.Run("refused: the approval time is not recorded", func(t *testing.T) {
		w, req := approvalWorld(func(p *agentwork.Proposal) { p.DecidedAt = time.Time{} })
		_, err := w.svc.Link(adminAgent(), req)
		require.ErrorIs(t, err, ErrRefused)
	})
	t.Run("GitHub's review as the approval needs no such check", func(t *testing.T) {
		w := newWorld()
		pr := openPR(7, planPath)
		pr.CreatedAt = decidedAt.Add(-24 * time.Hour)
		w.addPR(pr)
		_, err := w.svc.Link(adminAgent(), linkReq())
		require.NoError(t, err)
	})
}

func TestLink_OneApprovalCoversOnePullRequest(t *testing.T) {
	w, req := approvalWorld(nil)
	w.addPR(openPR(8, planPath))
	_, err := w.svc.Link(adminAgent(), req)
	require.NoError(t, err)

	again, err := w.svc.Link(adminAgent(), req)
	require.NoError(t, err, "the same pull request linked again is the same link")
	assert.Equal(t, "link-1", again.ID)

	_, err = w.svc.Link(adminAgent(), LinkRequest{PRURL: "https://github.com/acme-corp/infra/pull/8", ProposalID: req.ProposalID})
	require.ErrorIs(t, err, ErrRefused)
	assert.Contains(t, err.Error(), "one approval")
	assert.Len(t, w.store.links, 1)
}

func TestLink_TheApproverMustStillHoldTheirAuthority(t *testing.T) {
	disabled := time.Now()
	for name, mutate := range map[string]func(w *world){
		"the approver is gone": func(w *world) { delete(w.approvers.users, approverID) },
		"the approver was disabled": func(w *world) {
			u := w.approvers.users[approverID]
			u.DisabledAt = &disabled
			w.approvers.users[approverID] = u
		},
		"the approver is no longer an admin": func(w *world) {
			u := w.approvers.users[approverID]
			u.Role = auth.RoleAnalyst
			w.approvers.users[approverID] = u
		},
		"the approver's authority changed": func(w *world) {
			u := w.approvers.users[approverID]
			u.AuthorityVersion++
			w.approvers.users[approverID] = u
		},
		"no approver lookup is configured": func(w *world) { w.svc.WithApprovers(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			w, req := approvalWorld(nil)
			mutate(w)
			_, err := w.svc.Link(adminAgent(), req)
			require.ErrorIs(t, err, ErrRefused)
			assert.Empty(t, w.store.links)
		})
	}
	for name, mutate := range map[string]func(p *agentwork.Proposal){
		"the approval names no approver":    func(p *agentwork.Proposal) { p.DecidedByUserID = "" },
		"the approval has no authority":     func(p *agentwork.Proposal) { p.ApproverAuthority = 0 },
		"the authority differs from theirs": func(p *agentwork.Proposal) { p.ApproverAuthority = approverAuthority - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			w, req := approvalWorld(mutate)
			_, err := w.svc.Link(adminAgent(), req)
			require.ErrorIs(t, err, ErrRefused)
		})
	}
}

func TestLink_OutsideFilesSayWhenTheCountIsALowerBound(t *testing.T) {
	w := newWorld()
	pr := openPR(7, planPath, "a.tf")
	pr.FilesComplete = false
	w.addPR(pr)
	l, err := w.svc.Link(adminAgent(), linkReq())
	require.NoError(t, err)
	assert.Equal(t, 1, l.OutsideFiles)
	assert.True(t, l.OutsideIncomplete, "more files changed than were read: the count is a lower bound")

	w2 := newWorld()
	w2.addPR(openPR(7, planPath, "a.tf"))
	l, err = w2.svc.Link(adminAgent(), linkReq())
	require.NoError(t, err)
	assert.False(t, l.OutsideIncomplete)
}
