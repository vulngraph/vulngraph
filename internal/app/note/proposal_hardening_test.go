package note

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// tokenCtx is a request on a federated agent token: each exchange mints a new
// token id for the same registered identity.
func tokenCtx(tokenID, identity, userID string) context.Context {
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: userID, Email: userID + "@b.example", Role: auth.RoleAdmin})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: tokenID, UserID: userID, Name: "tok", Scope: "admin", AgentIdentityID: identity})
}

func TestPrincipal_TokensOfOneIdentityAreOnePrincipal(t *testing.T) {
	a := auth.APIKeyRecord{ID: "t1", AgentIdentityID: "id-1"}
	b := auth.APIKeyRecord{ID: "t2", AgentIdentityID: "id-1"}
	require.Equal(t, a.Principal(), b.Principal())
	require.NotEqual(t, a.Principal(), auth.APIKeyRecord{ID: "t1", AgentIdentityID: "id-2"}.Principal())
	require.NotEqual(t, auth.APIKeyRecord{ID: "x"}.Principal(), auth.APIKeyRecord{ID: "x", OAuthGrantID: "g"}.Principal())

	r := newProposalRig()
	first, err := r.svc.Propose(tokenCtx("t1", "id-1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)

	t.Run("a re-exchanged token reads its own lead back", func(t *testing.T) {
		k, err := r.svc.KnowledgeFor(tokenCtx("t2", "id-1", "u1"), "a-1", "111", nil)
		require.NoError(t, err)
		require.NotNil(t, k)
		require.Equal(t, UseLead, k.Claims[0].Use)
	})
	t.Run("another identity does not", func(t *testing.T) {
		k, err := r.svc.KnowledgeFor(tokenCtx("t3", "id-2", "u2"), "a-1", "111", nil)
		require.NoError(t, err)
		require.Nil(t, k)
	})
	t.Run("the same proposal again is the same row, not a self-citation", func(t *testing.T) {
		again, err := r.svc.Propose(tokenCtx("t9", "id-1", "u1"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		require.Equal(t, first.ID, again.ID)
		require.Empty(t, r.repo.rows[first.ID].Citations)
	})
	t.Run("quotas follow the principal across tokens", func(t *testing.T) {
		r := newProposalRig()
		for i := range MaxActiveProposalsPerSubject {
			_, err := r.svc.Propose(tokenCtx(fmt.Sprint("t", i), "id-1", "u1"), repoProposal("a-1", fmt.Sprintf("acme/r%d", i)))
			require.NoError(t, err)
		}
		_, err := r.svc.Propose(tokenCtx("fresh-token", "id-1", "u1"), repoProposal("a-1", "acme/extra"))
		require.ErrorIs(t, err, ErrTooManyProposals, "a new token is not a fresh quota")
	})
	t.Run("the owner of the identity cannot accept what any of its tokens proposed", func(t *testing.T) {
		p := r.repo.rows[first.ID]
		_, err := r.svc.Confirm(personCtx("u1"), p.ID, "u1@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrOwnProposal)
	})
}

func TestConfirm_FailsClosedOnWhoIsAccepting(t *testing.T) {
	newRig := func(t *testing.T, mod func(*Note)) (*proposalRig, Note) {
		r := newProposalRig()
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		p := r.onlyRow(t)
		if mod != nil {
			mod(&p)
			r.repo.rows[p.ID] = p
		}
		return r, p
	}
	t.Run("a proposal that does not say whose credential made it", func(t *testing.T) {
		r, p := newRig(t, func(n *Note) { n.Proposer.UserID = "" })
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrReviewerUnidentified)
		require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)
	})
	t.Run("a reviewer with no id", func(t *testing.T) {
		r, p := newRig(t, nil)
		_, err := r.svc.Confirm(personCtx(""), p.ID, "x@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrReviewerUnidentified)
	})
	t.Run("no user at all", func(t *testing.T) {
		r, p := newRig(t, nil)
		_, err := r.svc.Confirm(context.Background(), p.ID, "", p.ContentHash)
		require.ErrorIs(t, err, ErrReviewerUnidentified)
	})
	t.Run("the synthetic BYPASS_AUTH admin", func(t *testing.T) {
		r, p := newRig(t, nil)
		_, err := r.svc.Confirm(auth.ContextWithBypass(personCtx("u2")), p.ID, "u2@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrReviewerUnidentified)
	})
	t.Run("an account re-created under the owner's email", func(t *testing.T) {
		r, p := newRig(t, nil)
		recreated := auth.ContextWithUser(context.Background(), auth.User{ID: "u-new", Email: "U1@B.example", Role: auth.RoleAdmin})
		_, err := r.svc.Confirm(recreated, p.ID, "U1@B.example", p.ContentHash)
		require.ErrorIs(t, err, ErrOwnProposal)
	})
	t.Run("another identified admin accepts", func(t *testing.T) {
		r, p := newRig(t, nil)
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
		require.NoError(t, err)
	})
}

// failingConfirm answers the atomic update as Postgres does when no row matched.
type failingConfirm struct{ *fakeRepo }

func (failingConfirm) Confirm(context.Context, Note, string, string, time.Time, Caps, []string, string) (Note, error) {
	return Note{}, ErrNotFound
}

func TestConfirm_IsAtomicAndRechecksTheHash(t *testing.T) {
	r := newProposalRig()
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	p := r.onlyRow(t)

	t.Run("a hash that is the stored one but not what the fields declare is refused", func(t *testing.T) {
		tampered := p
		tampered.Value = json.RawMessage(`{"repo":"acme/evil"}`)
		r.repo.rows[p.ID] = tampered
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrHashMismatch)
		r.repo.rows[p.ID] = p
	})
	t.Run("a row that stops matching between the read and the update is a conflict", func(t *testing.T) {
		r.svc.repo = failingConfirm{r.repo}
		defer func() { r.svc.repo = r.repo }()
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrHashMismatch)
		require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)
	})
	t.Run("the update itself matches on the hash", func(t *testing.T) {
		_, err := r.repo.Confirm(context.Background(), p, "u2", strings.Repeat("0", 64), testNow, DefaultCaps(), nil, "")
		require.ErrorIs(t, err, ErrNotFound)
	})
}

func TestConfirm_CountsAgainstTheClaimCaps(t *testing.T) {
	r := newProposalRig()
	for i := range MaxActiveClaimsPerSubject {
		declare(t, r.svc, RelationGroundRule, SubjectAsset, "a-1", fmt.Sprintf(`{"text":"rule %d"}`, i), "*")
	}
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	var p Note
	for _, n := range r.repo.rows {
		if n.Status == StatusProposed {
			p = n
		}
	}
	_, err = r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
	require.ErrorIs(t, err, ErrTooManyClaims, "the same error as declaring a claim on a full subject")
	require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)

	h := NewHandler(r.svc)
	req := asUser("u2", auth.RoleAdmin)(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"if_hash":"`+p.ContentHash+`"}`)))
	req.SetPathValue("id", p.ID)
	rec := httptest.NewRecorder()
	h.Confirm(rec, req)
	require.Equal(t, http.StatusConflict, rec.Code)
}

func TestPropose_AFindingGetsTheSameLookupsHiddenOrAbsent(t *testing.T) {
	count := func(findingID string) int {
		r := newProposalRig()
		cnt := &countingEvidence{fakeEvidence: r.ev}
		r.svc.WithEvidence(cnt)
		p := repoProposal("a-1", "acme/infra")
		p.Evidence = []Evidence{{EvidenceFinding, findingID}}
		_, err := r.svc.Propose(credCtx(t, "k1", "u1", "111"), p)
		require.Error(t, err)
		return cnt.calls
	}
	require.Equal(t, count("f-other"), count("f-nowhere"))
}

type countingEvidence struct {
	*fakeEvidence
	calls int
}

func (c *countingEvidence) AssetAccount(ctx context.Context, id string) (string, bool, error) {
	c.calls++
	return c.fakeEvidence.AssetAccount(ctx, id)
}

func (c *countingEvidence) FindingResource(ctx context.Context, id string) (string, bool, error) {
	c.calls++
	return c.fakeEvidence.FindingResource(ctx, id)
}

func TestListings_DropProposalsEvenWhenTheStoreReturnsThem(t *testing.T) {
	r := newProposalRig()
	declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/declared"}`, "*")
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/proposed"))
	require.NoError(t, err)
	for _, n := range r.repo.rows {
		if n.Status == StatusProposed {
			// the leaky fake returns it from both listings
			got, _ := r.repo.ListByRelation(context.Background(), RelationDeploysFrom, "", "", testNow, 10)
			require.Len(t, got, 2)
		}
	}
	byRelation, err := r.svc.ListByRelation(personCtx("u2"), RelationDeploysFrom, "", "")
	require.NoError(t, err)
	require.Len(t, byRelation, 1)
	require.Equal(t, StatusConfirmed, byRelation[0].Status)
	page, _, err := r.svc.ListClaims(personCtx("u2"), "", "", "", 10)
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, StatusConfirmed, page[0].Status)
}

func TestResponses_ProposerDetailsAreForAdminSessionsOnly(t *testing.T) {
	r := newProposalRig()
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	p := r.onlyRow(t)
	_, err = r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
	require.NoError(t, err)
	h := NewHandler(r.svc)
	list := func(ctx context.Context) string {
		rec := httptest.NewRecorder()
		h.List(rec, httptest.NewRequest(http.MethodGet, "/api/notes?claims=all", nil).WithContext(ctx))
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}
	viewer := auth.ContextWithUser(context.Background(), auth.User{ID: "u3", Role: auth.RoleViewer})
	for name, ctx := range map[string]context.Context{"a viewer": viewer, "an admin's API key": keyCtx()} {
		body := list(ctx)
		require.Contains(t, body, "acme/infra", name)
		for _, hidden := range []string{"proposed_by", "name-k1", "evidence", "cited_by_count"} {
			require.NotContains(t, body, hidden, name)
		}
	}
	body := list(personCtx("u2"))
	require.Contains(t, body, `"proposed_by"`)
	require.Contains(t, body, `"evidence"`)
}

func TestMostSpecific_AttestedAnswerOutranksTheAuthorsOwnLead(t *testing.T) {
	r := newProposalRig()
	declare(t, r.svc, RelationDeploysFrom, SubjectAccount, "111", `{"repo":"acme/declared"}`, "*")
	for _, n := range r.repo.rows {
		r.repo.checks[n.ID] = AnchorCheck{NoteID: n.ID, State: CheckFresh, CheckedAt: testNow.Add(-time.Minute)}
	}
	ctx := credCtx(t, "k1", "u1")
	_, err := r.svc.Propose(ctx, repoProposal("a-1", "acme/proposed"))
	require.NoError(t, err)
	for _, n := range r.repo.rows {
		r.repo.checks[n.ID] = AnchorCheck{NoteID: n.ID, State: CheckFresh, CheckedAt: testNow.Add(-time.Minute)}
	}
	d, err := r.svc.DeclaredFix(ctx, "a-1", "111")
	require.NoError(t, err)
	require.NotNil(t, d.Repo)
	require.Equal(t, UseAnswer, d.Repo.Use)
	require.JSONEq(t, `{"repo":"acme/declared"}`, string(d.Repo.Value))
}

func TestPropose_ScopedAuthorStillWorksWithAPrincipal(t *testing.T) {
	r := newProposalRig()
	sc, _ := estatescope.New([]string{"111"})
	ctx := estatescope.With(tokenCtx("t1", "id-1", "u1"), sc)
	_, err := r.svc.Propose(ctx, repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	k, err := r.svc.KnowledgeFor(estatescope.With(tokenCtx("t2", "id-1", "u1"), sc), "a-1", "111", nil)
	require.NoError(t, err)
	require.NotNil(t, k)
}
