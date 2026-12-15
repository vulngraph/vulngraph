package codefix

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

const prURL = "https://github.com/acme-corp/infra/pull/7"

func TestParsePRURL(t *testing.T) {
	ref, err := ParsePRURL(" https://github.com/acme-corp/infra/pull/7/ ")
	require.NoError(t, err)
	assert.Equal(t, PRRef{Host: "github.com", Owner: "acme-corp", Name: "infra", Number: 7}, ref)
	ref, err = ParsePRURL("https://ghe.example.com/Acme/Infra/pull/12")
	require.NoError(t, err)
	assert.Equal(t, "ghe.example.com", ref.Host)

	for name, raw := range map[string]string{
		"empty":                 "",
		"http":                  "http://github.com/acme-corp/infra/pull/7",
		"issue":                 "https://github.com/acme-corp/infra/issues/7",
		"files tab":             "https://github.com/acme-corp/infra/pull/7/files",
		"query":                 "https://github.com/acme-corp/infra/pull/7?x=1",
		"fragment":              "https://github.com/acme-corp/infra/pull/7#diff",
		"user info":             "https://github.com@evil.example/acme-corp/infra/pull/7",
		"user info with colon":  "https://user:pw@github.com/acme-corp/infra/pull/7",
		"port":                  "https://github.com:8443/acme-corp/infra/pull/7",
		"number zero":           "https://github.com/acme-corp/infra/pull/0",
		"number too long":       "https://github.com/acme-corp/infra/pull/1234567890",
		"not a number":          "https://github.com/acme-corp/infra/pull/x",
		"path traversal":        "https://github.com/acme-corp/../infra/pull/7",
		"encoded slash":         "https://github.com/acme-corp%2Finfra/pull/7",
		"extra segment":         "https://github.com/a/b/c/pull/7",
		"missing repo":          "https://github.com/acme-corp/pull/7",
		"scheme-relative":       "//github.com/acme-corp/infra/pull/7",
		"javascript":            "javascript:alert(1)",
		"newline smuggled":      "https://github.com/acme-corp/infra/pull/7\nhttps://evil.example",
		"overlong":              "https://github.com/acme-corp/infra/pull/7/" + string(make([]byte, 600)),
		"empty host":            "https:///acme-corp/infra/pull/7",
		"dot-dot owner":         "https://github.com/../infra/pull/7",
		"backslash":             "https://github.com\\acme-corp/infra/pull/7",
		"unicode lookalike dot": "https://github.com/acme-corp/infra/pull/７",
	} {
		_, err := ParsePRURL(raw)
		require.ErrorIs(t, err, ErrInvalid, name)
	}
}

func linkReq() LinkRequest { return LinkRequest{PRURL: prURL, FindingID: findingID} }

func TestLink_PRReviewGateLinksWithoutAProposal(t *testing.T) {
	w := newWorld()
	w.addPR(openPR(7, planPath, "modules/net/variables.tf", "README.md"))
	l, err := w.svc.Link(adminAgent(), linkReq())
	require.NoError(t, err)
	assert.Equal(t, GatePRReview, l.Gate)
	assert.Equal(t, PROpen, l.State)
	assert.Equal(t, repoName, l.Repo)
	assert.Equal(t, planPath, l.Path)
	assert.Equal(t, sgID, l.AssetID)
	assert.Equal(t, "key:k1", l.Agent)
	assert.Equal(t, 2, l.OutsideFiles, "files outside the planned path are counted")
	assert.Empty(t, l.ProposalID)

	again, err := w.svc.Link(adminAgent(), linkReq())
	require.NoError(t, err)
	assert.Equal(t, l.ID, again.ID, "linking the same pull request again is a no-op")
	assert.Len(t, w.store.links, 1)
}

func TestLink_AnAlreadyMergedPullRequestIsRefusedUnderEitherGate(t *testing.T) {
	merged := func() PullRequest {
		pr := openPR(7, planPath)
		pr.State, pr.Merged, pr.MergeCommit, pr.MergedAt = "closed", true, "abc123", testNow.Add(-time.Hour)
		return pr
	}
	w := newWorld()
	w.addPR(merged())
	_, err := w.svc.Link(adminAgent(), linkReq())
	require.ErrorIs(t, err, ErrRefused, "GitHub's review as the approval: an old merged change is not a fix made for this finding")
	assert.Contains(t, err.Error(), "already merged")
	assert.Empty(t, w.store.links)

	w, req := approvalWorld(nil)
	w.addPR(merged())
	_, err = w.svc.Link(adminAgent(), req)
	require.ErrorIs(t, err, ErrRefused)
	assert.Contains(t, err.Error(), "already merged")
}

func TestLink_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(w *world)
		req    LinkRequest
		want   error
		reason string
	}{
		"wrong repo in the URL": {func(w *world) {}, LinkRequest{PRURL: "https://github.com/acme-corp/other/pull/7", FindingID: findingID}, ErrRefused, "the plan's repo"},
		"wrong path": {func(w *world) {
			w.addPR(openPR(7, "somewhere/else.tf", "docs/readme.md"))
		}, linkReq(), ErrRefused, "does not change " + planPath},
		"a sibling file sharing the path's prefix": {func(w *world) {
			w.addPR(openPR(7, planPath+".bak", "modules/net/main.tfvars"))
		}, linkReq(), ErrRefused, "does not change"},
		"truncated file list without the path": {func(w *world) {
			pr := openPR(7, "a.tf")
			pr.FilesComplete = false
			w.addPR(pr)
		}, linkReq(), ErrRefused, "more files than Vulngraph reads"},
		"nonexistent pull request": {func(w *world) {}, linkReq(), ErrRefused, "has no pull request #7"},
		"unreadable pull request":  {func(w *world) { w.prs.err = ErrUnreadable }, linkReq(), ErrUnreadable, ""},
		"base is not the default branch": {func(w *world) {
			pr := openPR(7, planPath)
			pr.BaseRef = "release/1.0"
			w.addPR(pr)
		}, linkReq(), ErrRefused, "default branch"},
		"a closed unmerged pull request": {func(w *world) {
			pr := openPR(7, planPath)
			pr.State = "closed"
			w.addPR(pr)
		}, linkReq(), ErrRefused, "closed and was not merged"},
		"GitHub reports another repo (a fork or a rename)": {func(w *world) {
			pr := openPR(7, planPath)
			pr.Repo = "attacker/infra"
			w.prs.prs[repoName+"#7"] = pr
		}, linkReq(), ErrRefused, "not #7 in"},
		"the URL is on another host than the pull request": {func(w *world) {
			pr := openPR(7, planPath)
			pr.HTMLURL = "https://ghe.example.com/acme-corp/infra/pull/7"
			w.addPR(pr)
		}, linkReq(), ErrRefused, "own address"},
		"unknown finding":   {func(w *world) {}, LinkRequest{PRURL: prURL, FindingID: "nope"}, ErrNotFound, ""},
		"no finding":        {func(w *world) {}, LinkRequest{PRURL: prURL}, ErrInvalid, ""},
		"malformed URL":     {func(w *world) {}, LinkRequest{PRURL: "https://evil.example/acme-corp/infra/pull/7/files", FindingID: findingID}, ErrInvalid, ""},
		"plan abstains now": {func(w *world) { w.assets.fix.Repos = nil }, linkReq(), ErrRefused, "no established plan"},
		"default branch unknown": {func(w *world) {
			a := w.assets.assets[repoName]
			delete(a.Metadata, "default_branch")
			w.assets.assets[repoName] = a
			w.addPR(openPR(7, planPath))
		}, linkReq(), ErrRefused, "default branch is not known"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			tc.mutate(w)
			_, err := w.svc.Link(adminAgent(), tc.req)
			require.ErrorIs(t, err, tc.want)
			if tc.reason != "" {
				assert.Contains(t, err.Error(), tc.reason)
			}
			assert.Empty(t, w.store.links, "a refused link stores nothing")
		})
	}
}

func TestLink_CallerRules(t *testing.T) {
	w := newWorld()
	w.addPR(openPR(7, planPath))
	scope, _ := estatescope.New([]string{"111122223333"})
	person := auth.ContextWithUser(context.Background(), auth.User{ID: "u", Role: auth.RoleAdmin})
	analyst := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), auth.User{ID: "u", Role: auth.RoleAnalyst}), auth.APIKeyRecord{ID: "k2"})
	for name, ctx := range map[string]context.Context{
		"anonymous":       context.Background(),
		"a person":        person,
		"an analyst key":  analyst,
		"account-limited": estatescope.With(adminAgent(), scope),
	} {
		_, err := w.svc.Link(ctx, linkReq())
		require.Error(t, err, name)
	}
	_, err := w.svc.Link(estatescope.With(adminAgent(), scope), linkReq())
	require.ErrorIs(t, err, ErrForbidden)
	assert.Empty(t, w.store.links)
}

func TestLink_VulngraphApprovalGateNeedsAnApprovedProposal(t *testing.T) {
	prop := func(mutate func(p *agentwork.Proposal)) *world {
		w := newWorld()
		w.unprotect()
		w.addPR(openPR(7, planPath))
		p := approvedProposal("key:k1")
		if mutate != nil {
			mutate(&p)
		}
		w.proposals.byID[p.ID] = p
		return w
	}
	req := LinkRequest{PRURL: prURL, ProposalID: approvedProposal("").ID}

	t.Run("no proposal", func(t *testing.T) {
		w := prop(nil)
		_, err := w.svc.Link(adminAgent(), linkReq())
		require.ErrorIs(t, err, ErrRefused)
		assert.Contains(t, err.Error(), "propose_code_fix")
		assert.Empty(t, w.store.links)
	})
	t.Run("an approved proposal links", func(t *testing.T) {
		w := prop(nil)
		l, err := w.svc.Link(adminAgent(), req)
		require.NoError(t, err)
		assert.Equal(t, GateVulngraphApproval, l.Gate)
		assert.Equal(t, req.ProposalID, l.ProposalID)
		assert.Equal(t, findingID, l.FindingID, "the finding comes from the proposal")
	})
	for name, mutate := range map[string]func(p *agentwork.Proposal){
		"pending":          func(p *agentwork.Proposal) { p.Status = agentwork.StatusPending },
		"denied":           func(p *agentwork.Proposal) { p.Status = agentwork.StatusDenied },
		"superseded":       func(p *agentwork.Proposal) { p.Status = agentwork.StatusSuperseded },
		"approval expired": func(p *agentwork.Proposal) { p.ApprovalExpiresAt = testNow },
		"another agent's":  func(p *agentwork.Proposal) { p.Agent = "key:k9" },
		"another repo":     func(p *agentwork.Proposal) { p.Params[agentwork.ParamRepo] = "acme-corp/other" },
		"another path":     func(p *agentwork.Proposal) { p.Params[agentwork.ParamPath] = "elsewhere.tf" },
		"a cloud proposal": func(p *agentwork.Proposal) { p.Kind = agentwork.ProposalCloudAction },
		"another finding":  func(p *agentwork.Proposal) { p.FindingID = "f-other" },
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			w := prop(mutate)
			r := req
			if name == "another finding" {
				r.FindingID = findingID
			}
			_, err := w.svc.Link(adminAgent(), r)
			require.ErrorIs(t, err, ErrRefused)
			assert.Empty(t, w.store.links)
		})
	}
	t.Run("unknown proposal", func(t *testing.T) {
		w := prop(nil)
		_, err := w.svc.Link(adminAgent(), LinkRequest{PRURL: prURL, ProposalID: "22222222-2222-4222-8222-222222222222"})
		require.ErrorIs(t, err, ErrNotFound)
	})
}

// A pull request is held to the plan as it stands now: the same one that links
// where GitHub's review is the approval is refused once the repo is unprotected.
func TestLink_ARepoThatBecameUnprotectedNeedsTheApproval(t *testing.T) {
	w := newWorld()
	w.addPR(openPR(7, planPath))
	_, err := w.svc.Link(adminAgent(), linkReq())
	require.NoError(t, err, "protected: GitHub's review is the approval")

	w2 := newWorld()
	w2.unprotect()
	w2.addPR(openPR(7, planPath))
	_, err = w2.svc.Link(adminAgent(), linkReq())
	require.ErrorIs(t, err, ErrRefused, "the same pull request on an unprotected repo needs the person")
}

func TestLink_BoundsLinksPerFinding(t *testing.T) {
	w := newWorld()
	for n := 1; n <= MaxLinksPerFinding+1; n++ {
		w.addPR(openPR(n, planPath))
	}
	for n := 1; n <= MaxLinksPerFinding; n++ {
		_, err := w.svc.Link(adminAgent(), LinkRequest{PRURL: "https://github.com/acme-corp/infra/pull/" + itoa(n), FindingID: findingID})
		require.NoError(t, err)
	}
	_, err := w.svc.Link(adminAgent(), LinkRequest{PRURL: "https://github.com/acme-corp/infra/pull/" + itoa(MaxLinksPerFinding+1), FindingID: findingID})
	require.ErrorIs(t, err, ErrTooMany)
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}
