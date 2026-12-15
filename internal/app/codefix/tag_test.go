package codefix

import (
	"context"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

var tokenRE = regexp.MustCompile(`^[a-z2-7]{32}$`)

func TestTag_IssuesAnOpaqueTokenBoundToThePlan(t *testing.T) {
	w := newWorld()
	tag, err := w.svc.Tag(adminAgent(), findingID, "")
	require.NoError(t, err)
	assert.Regexp(t, tokenRE, tag.Token)
	assert.Equal(t, "vulngraph/fix-sg-open-ssh-"+tag.Token[:10], tag.Branch)
	assert.Equal(t, "Vulngraph-Fix: "+tag.Token, tag.Trailer())
	assert.Equal(t, findingID, tag.FindingID)
	assert.Equal(t, repoName, tag.Repo)
	assert.Equal(t, planPath, tag.Path)
	assert.Equal(t, "key:k1", tag.Agent)
	assert.Equal(t, TagTTL, tag.ExpiresAt.Sub(tag.CreatedAt))
	assert.Len(t, w.store.tags, 1, "the tag is stored with the plan's binding")

	again, err := w.svc.Tag(adminAgent(), findingID, "")
	require.NoError(t, err)
	assert.Equal(t, tag.Token, again.Token, "a repeated plan returns the tag it issued")
	assert.Len(t, w.store.tags, 1)

	other := newWorld()
	otherTag, err := other.svc.Tag(adminAgent(), findingID, "")
	require.NoError(t, err)
	assert.NotEqual(t, tag.Token, otherTag.Token, "tokens are random, not derived from what they are bound to")
}

func TestTag_OnlyAnAdminAgentIsGivenOne(t *testing.T) {
	w := newWorld()
	analyst := auth.ContextWithAPIKey(auth.ContextWithUser(context.Background(), auth.User{ID: "u", Role: auth.RoleAnalyst}), auth.APIKeyRecord{ID: "k2"})
	person := auth.ContextWithUser(context.Background(), auth.User{ID: "u", Role: auth.RoleAdmin})
	for name, ctx := range map[string]context.Context{"anonymous": context.Background(), "an analyst key": analyst, "a person": person} {
		_, err := w.svc.Tag(ctx, findingID, "")
		require.ErrorIs(t, err, ErrForbidden, name)
	}
	assert.Empty(t, w.store.tags)
}

func TestTag_RefusalsIssueNothing(t *testing.T) {
	for name, mutate := range map[string]func(w *world){
		"the plan abstains": func(w *world) { w.assets.fix.Repos = nil },
		"the repo's inventory is stale": func(w *world) {
			a := w.assets.assets[repoName]
			a.LastSeen = testNow.Add(-72 * time.Hour)
			w.assets.assets[repoName] = a
		},
		"a person must approve first": func(w *world) { w.unprotect() },
		"two hosts collect the repo":  func(w *world) { w.hosts.err = ErrAmbiguousRepo },
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			mutate(w)
			_, err := w.svc.Tag(adminAgent(), findingID, "")
			require.ErrorIs(t, err, ErrRefused)
			assert.Empty(t, w.store.tags)
		})
	}
	t.Run("too many outstanding", func(t *testing.T) {
		w := newWorld()
		for i := 0; i < MaxTagsPerFinding; i++ {
			w.store.tags = append(w.store.tags, Tag{ID: itoa(i), Token: "t" + itoa(i), FindingID: findingID, Agent: "key:other" + itoa(i), ExpiresAt: testNow.Add(time.Hour)})
		}
		_, err := w.svc.Tag(adminAgent(), findingID, "")
		require.ErrorIs(t, err, ErrTooMany)
	})
}

func TestTag_ForAProposalThatAsksForApproval(t *testing.T) {
	setup := func(mutate func(p *agentwork.Proposal)) (*world, string) {
		w := newWorld()
		w.unprotect()
		p := approvedProposal("key:k1")
		p.Status = agentwork.StatusPending
		if mutate != nil {
			mutate(&p)
		}
		w.proposals.byID[p.ID] = p
		return w, p.ID
	}
	w, id := setup(nil)
	tag, err := w.svc.Tag(adminAgent(), findingID, id)
	require.NoError(t, err)
	assert.Equal(t, id, tag.ProposalID, "the tag is bound to the proposal")

	for name, mutate := range map[string]func(p *agentwork.Proposal){
		"another agent's":  func(p *agentwork.Proposal) { p.Agent = "key:k9" },
		"denied":           func(p *agentwork.Proposal) { p.Status = agentwork.StatusDenied },
		"withdrawn":        func(p *agentwork.Proposal) { p.Status = agentwork.StatusWithdrawn },
		"another finding":  func(p *agentwork.Proposal) { p.FindingID = "f-other" },
		"another repo":     func(p *agentwork.Proposal) { p.Params[agentwork.ParamRepo] = "acme-corp/other" },
		"another path":     func(p *agentwork.Proposal) { p.Params[agentwork.ParamPath] = "elsewhere.tf" },
		"a cloud proposal": func(p *agentwork.Proposal) { p.Kind = agentwork.ProposalCloudAction },
	} {
		t.Run("refused: "+name, func(t *testing.T) {
			w, id := setup(mutate)
			_, err := w.svc.Tag(adminAgent(), findingID, id)
			require.ErrorIs(t, err, ErrRefused)
			assert.Empty(t, w.store.tags)
		})
	}
	t.Run("an unknown proposal", func(t *testing.T) {
		w, _ := setup(nil)
		_, err := w.svc.Tag(adminAgent(), findingID, "22222222-2222-4222-8222-222222222222")
		require.ErrorIs(t, err, ErrNotFound)
	})
}

func TestSlug(t *testing.T) {
	for in, want := range map[string]string{
		"sg-open-ssh":                 "sg-open-ssh",
		"AWS::EC2.SG Open/SSH":        "aws-ec2-sg-open-ssh",
		"  --  ":                      "finding",
		"":                            "finding",
		"CVE-2024-1234":               "cve-2024-1234",
		"x\n; rm -rf /":               "x-rm-rf",
		"a" + string(make([]rune, 5)): "a",
	} {
		assert.Equal(t, want, slug(in), in)
	}
	assert.LessOrEqual(t, len(slug("a-very-long-check-id-that-goes-on-and-on-and-on-and-on-forever")), maxSlug)
}

func TestTag_OnlyToACredentialAllowedToLink(t *testing.T) {
	limited := func(tools ...string) context.Context {
		ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u-owner", Role: auth.RoleAdmin, AuthorityVersion: ownerAuthority})
		return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "k1", Limits: auth.CredentialLimits{Tools: tools}})
	}
	w := newWorld()
	_, err := w.svc.Tag(limited("plan_code_fix", "get_asset_context"), findingID, "")
	require.ErrorIs(t, err, ErrForbidden, "a tag is a way to link, so it is not given to a key that may not link")
	assert.Empty(t, w.store.tags)

	_, err = w.svc.Tag(limited("plan_code_fix", LinkTool), findingID, "")
	require.NoError(t, err)
}
