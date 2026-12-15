package codefix

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// taggedWorld is a protected repo, a tag issued for the plan, and an open pull
// request #7 carrying the tag's branch name.
func taggedWorld(t *testing.T) (*world, Tag) {
	t.Helper()
	w := newWorld()
	tag, err := w.svc.Tag(adminAgent(), findingID, "")
	require.NoError(t, err)
	w.addPR(openPR(7, planPath))
	w.listed(candidate(7, tag.Branch, ""))
	return w, tag
}

func candidate(n int, headRef, body string) Candidate {
	return Candidate{
		Number: n, HTMLURL: fmt.Sprintf("https://github.com/%s/pull/%d", repoName, n), BaseRepo: repoName, HeadRepo: repoName,
		HeadRef: headRef, Body: body,
	}
}

func (w *world) listed(cs ...Candidate) { w.prs.open = append(w.prs.open, cs...) }

func TestDiscover_ATaggedPullRequestIsLinkedThroughTheSameChecks(t *testing.T) {
	w, tag := taggedWorld(t)
	res, err := w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, DiscoverResult{Repos: 1, Matched: 1, Linked: 1}, res)
	require.Len(t, w.store.links, 1)
	l := w.store.links[0]
	assert.Equal(t, 7, l.Number)
	assert.Equal(t, findingID, l.FindingID)
	assert.Equal(t, "key:k1", l.Agent, "the link is the agent the tag was issued to")
	assert.Equal(t, discoveredBy, l.LinkedBy)
	assert.Equal(t, GatePRReview, l.Gate)
	assert.Equal(t, "main", l.BaseRef, "the same checks stored the same facts")
	assert.Equal(t, 1, w.store.scanned[tag.ID])

	// The tag is used up: a repeat run lists nothing.
	reads := w.prs.listReads
	res, err = w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, DiscoverResult{}, res)
	assert.Equal(t, reads, w.prs.listReads, "a repo with no outstanding tag is not listed")
}

func TestDiscover_TheTrailerFindsItToo(t *testing.T) {
	w, tag := taggedWorld(t)
	w.prs.open = []Candidate{candidate(7, "agent/some-name", "Closes the finding.\n\n"+tag.Trailer()+"\n")}
	res, err := w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, res.Linked)
}

func TestDiscover_ATokenAloneIsNeverAuthority(t *testing.T) {
	for name, tc := range map[string]struct {
		cand    func(tag Tag) Candidate
		matched int
	}{
		"an unknown token":             {func(Tag) Candidate { return candidate(7, "x", "Vulngraph-Fix: "+"a234567a234567a234567a234567a2") }, 0},
		"a lookalike branch":           {func(Tag) Candidate { return candidate(7, "vulngraph/fix-sg-open-ssh-0000000000", "") }, 0},
		"the token as a substring":     {func(tag Tag) Candidate { return candidate(7, "x", "see "+tag.Token) }, 0},
		"a trailer for a longer token": {func(tag Tag) Candidate { return candidate(7, "x", "Vulngraph-Fix: "+tag.Token+"x") }, 0},
		"a fork's pull request": {func(tag Tag) Candidate {
			c := candidate(7, tag.Branch, tag.Trailer())
			c.HeadRepo = "attacker/infra"
			return c
		}, 0},
		"a pull request into another repo": {func(tag Tag) Candidate {
			c := candidate(7, tag.Branch, tag.Trailer())
			c.BaseRepo = "acme-corp/other"
			return c
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			w, tag := taggedWorld(t)
			w.prs.open = []Candidate{tc.cand(tag)}
			res, err := w.svc.Discover(context.Background())
			require.NoError(t, err)
			assert.Equal(t, tc.matched, res.Matched)
			assert.Empty(t, w.store.links)
			assert.Zero(t, w.prs.reads, "an unmatched pull request is never read")
		})
	}
}

func TestDiscover_AMatchedPullRequestStillHasToPassLink(t *testing.T) {
	for name, mutate := range map[string]func(w *world, tag Tag){
		"it does not change the planned path": func(w *world, _ Tag) { w.addPR(openPR(7, "somewhere/else.tf")) },
		"it targets another branch": func(w *world, _ Tag) {
			pr := openPR(7, planPath)
			pr.BaseRef = "release/1.0"
			w.addPR(pr)
		},
		"it is already merged": func(w *world, _ Tag) {
			pr := openPR(7, planPath)
			pr.State, pr.Merged, pr.MergedAt = "closed", true, testNow.Add(-time.Hour)
			w.addPR(pr)
		},
		"the repo's inventory is stale": func(w *world, _ Tag) {
			a := w.assets.assets[repoName]
			a.LastSeen = testNow.Add(-72 * time.Hour)
			w.assets.assets[repoName] = a
		},
		"the review rule is gone":    func(w *world, _ Tag) { w.unprotect() },
		"two hosts collect the repo": func(w *world, _ Tag) { w.hosts.err = ErrAmbiguousRepo },
		"the plan moved":             func(w *world, _ Tag) { w.assets.fix.Repos[0].Path = "modules/other/main.tf" },
		"the admin lost their rights": func(w *world, _ Tag) {
			u := w.approvers.users["u-owner"]
			u.Role = auth.RoleAnalyst
			w.approvers.users["u-owner"] = u
		},
		"the admin's authority changed": func(w *world, _ Tag) {
			u := w.approvers.users["u-owner"]
			u.AuthorityVersion++
			w.approvers.users["u-owner"] = u
		},
		"the admin was disabled": func(w *world, _ Tag) {
			u := w.approvers.users["u-owner"]
			now := time.Now()
			u.DisabledAt = &now
			w.approvers.users["u-owner"] = u
		},
		"the admin is gone": func(w *world, _ Tag) { delete(w.approvers.users, "u-owner") },
		"no issuer lookup":  func(w *world, _ Tag) { w.svc.WithApprovers(nil) },
		"too many links already": func(w *world, _ Tag) {
			for i := 0; i < MaxLinksPerFinding; i++ {
				w.store.links = append(w.store.links, Link{ID: itoa(i), FindingID: findingID, Repo: repoName, Number: 100 + i})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, tag := taggedWorld(t)
			mutate(w, tag)
			before := len(w.store.links)
			res, err := w.svc.Discover(context.Background())
			require.NoError(t, err)
			assert.Equal(t, 0, res.Linked)
			assert.Len(t, w.store.links, before, "nothing is linked")
			for _, l := range w.store.links {
				assert.NotEqual(t, 7, l.Number, "pull request 7 was not linked")
			}
			assert.False(t, w.store.consumed(tag.ID), "a refused pull request leaves its tag")
		})
	}
}

func TestDiscover_ARefusedTagIsNotLookedAtAgainAtOnce(t *testing.T) {
	w, tag := taggedWorld(t)
	w.addPR(openPR(7, "somewhere/else.tf"))
	res, err := w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, res.Refused)
	assert.True(t, w.store.refused[tag.ID])
	reads := w.prs.listReads
	_, err = w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, reads, w.prs.listReads, "a refused tag waits before it is looked at again")
}

func TestDiscover_UnderAnApprovalTheProposalAndTheOrderStillCount(t *testing.T) {
	setup := func(mutate func(p *agentwork.Proposal)) (*world, Tag) {
		w := newWorld()
		w.unprotect()
		p := approvedProposal("key:k1")
		p.Status = agentwork.StatusPending
		w.proposals.byID[p.ID] = p
		tag, err := w.svc.Tag(adminAgent(), findingID, p.ID)
		require.NoError(t, err)
		approved := approvedProposal("key:k1")
		if mutate != nil {
			mutate(&approved)
		}
		w.proposals.byID[p.ID] = approved
		w.addPR(openPR(7, planPath))
		w.listed(candidate(7, tag.Branch, ""))
		return w, tag
	}
	t.Run("approved, and the pull request opened after it", func(t *testing.T) {
		w, _ := setup(nil)
		res, err := w.svc.Discover(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 1, res.Linked)
		assert.Equal(t, GateVulngraphApproval, w.store.links[0].Gate)
		assert.NotEmpty(t, w.store.links[0].ProposalID)
	})
	for name, mutate := range map[string]func(p *agentwork.Proposal){
		"not approved yet":               func(p *agentwork.Proposal) { p.Status = agentwork.StatusPending },
		"denied":                         func(p *agentwork.Proposal) { p.Status = agentwork.StatusDenied },
		"the approval ran out":           func(p *agentwork.Proposal) { p.ApprovalExpiresAt = testNow },
		"opened before the approval":     func(p *agentwork.Proposal) { p.DecidedAt = testNow },
		"the approver lost authority":    func(p *agentwork.Proposal) { p.ApproverAuthority++ },
		"superseded by a later revision": func(p *agentwork.Proposal) { p.Status = agentwork.StatusSuperseded },
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			w, _ := setup(mutate)
			res, err := w.svc.Discover(context.Background())
			require.NoError(t, err)
			assert.Equal(t, 1, res.Refused)
			assert.Empty(t, w.store.links)
		})
	}
	t.Run("the proposal cannot be read", func(t *testing.T) {
		w, _ := setup(nil)
		w.proposals.byID = map[string]agentwork.Proposal{}
		res, err := w.svc.Discover(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 1, res.Unread)
		assert.Empty(t, w.store.links)
	})
}

func TestDiscover_IsBounded(t *testing.T) {
	w := newWorld()
	for i := 0; i < MaxDiscoverRepos+10; i++ {
		repo := fmt.Sprintf("acme-corp/repo-%d", i)
		for j := 0; j < 3; j++ {
			w.store.tags = append(w.store.tags, Tag{ID: fmt.Sprintf("t-%d-%d", i, j), Token: fmt.Sprintf("tok%d%d", i, j), Repo: repo, FindingID: "f", ExpiresAt: testNow.Add(time.Hour)})
		}
	}
	res, err := w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, MaxDiscoverRepos, res.Repos)
	assert.Equal(t, MaxDiscoverRepos, w.prs.listReads, "one listing per repo with a tag, however many tags it has, and no more than the bound")

	w2 := newWorld()
	w2.store.tags = []Tag{{ID: "old", Token: "old", Repo: repoName, FindingID: findingID, ExpiresAt: testNow.Add(-time.Minute)}}
	_, err = w2.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Zero(t, w2.prs.listReads, "an expired tag is not looked for")
}

func TestDiscover_AnUnreadableListingChangesNothing(t *testing.T) {
	w, tag := taggedWorld(t)
	w.prs.listErr = ErrUnreadable
	res, err := w.svc.Discover(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, res.Unread)
	assert.Empty(t, w.store.links)
	assert.Zero(t, w.store.scanned[tag.ID], "an unread repo is not marked as scanned")
	assert.False(t, w.store.refused[tag.ID])
}

func TestHasTrailer(t *testing.T) {
	tok := "abcdefghijklmnopqrstuvwxyz234567"
	for body, want := range map[string]bool{
		"Vulngraph-Fix: " + tok:                          true,
		"text\r\nVulngraph-Fix:   " + tok + "  \r\nmore": true,
		"  Vulngraph-Fix: " + tok:                        true,
		"Vulngraph-Fix:" + tok:                           true,
		"not Vulngraph-Fix: " + tok:                      false,
		"vulngraph-fix: " + tok:                          false,
		"Vulngraph-Fix: " + tok + "a":                    false,
		"Vulngraph-Fix: a" + tok:                         false,
		"":                                               false,
	} {
		assert.Equal(t, want, hasTrailer(body, tok), "%q", body)
	}
	assert.False(t, hasTrailer(string(make([]byte, maxBodyScan))+"Vulngraph-Fix: "+tok, tok), "a trailer past the scan bound is not read")
}

// The pull request would pass link_pull_request as it stands: it is the tag that
// was issued for another place.
func TestDiscover_ATagIsBoundToWhereTheFixWent(t *testing.T) {
	for name, move := range map[string]func(w *world){
		"the path moved": func(w *world) { w.assets.fix.Repos[0].Path = "modules/other/main.tf" },
	} {
		t.Run(name, func(t *testing.T) {
			w, tag := taggedWorld(t)
			move(w)
			w.addPR(openPR(7, planPath, "modules/other/main.tf"))

			_, err := w.svc.Link(adminAgent(), linkReq())
			require.NoError(t, err, "link_pull_request, with no tag in play, accepts it")
			w.store.links = nil

			res, err := w.svc.Discover(context.Background())
			require.NoError(t, err)
			assert.Equal(t, 1, res.Refused, "the tag was issued for %s", tag.Path)
			assert.Empty(t, w.store.links)
		})
	}
}
