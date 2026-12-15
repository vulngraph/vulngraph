package note

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// fakeEvidence is an EvidenceSource over fixed rows: assets by id to account,
// findings by id to resource.
type fakeEvidence struct {
	assets   map[string]string
	findings map[string]string
	err      error
}

func (f *fakeEvidence) AssetAccount(_ context.Context, id string) (string, bool, error) {
	a, ok := f.assets[id]
	return a, ok, f.err
}

func (f *fakeEvidence) FindingResource(_ context.Context, id string) (string, bool, error) {
	r, ok := f.findings[id]
	return r, ok, f.err
}

// credCtx is a request on an API key owned by user, limited to accounts when any are given.
func credCtx(t *testing.T, keyID, userID string, accounts ...string) context.Context {
	t.Helper()
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: userID, Email: userID + "@b.example", Role: auth.RoleAdmin})
	ctx = auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: keyID, UserID: userID, Name: "name-" + keyID, Scope: "admin"})
	if len(accounts) > 0 {
		ctx = estatescope.With(ctx, scopeOf(t, accounts...))
	}
	return ctx
}

// personCtx is a signed-in admin session.
func personCtx(userID string) context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: userID, Email: userID + "@b.example", Role: auth.RoleAdmin})
}

type proposalRig struct {
	repo *fakeRepo
	svc  *Service
	aud  *fakeAuditor
	ev   *fakeEvidence
}

func newProposalRig() *proposalRig {
	repo := newFakeRepo()
	svc, aud := clockedService(repo)
	ev := &fakeEvidence{
		assets:   map[string]string{"a-1": "111", "a-2": "111", "a-other": "222"},
		findings: map[string]string{"f-1": "a-1", "f-other": "a-other"},
	}
	svc.WithEvidence(ev).WithAssetAccounts(&fakeAccounts{accounts: ev.assets})
	return &proposalRig{repo: repo, svc: svc, aud: aud, ev: ev}
}

func repoProposal(subject, repo string) Proposal {
	return Proposal{
		Relation: RelationDeploysFrom, SubjectKind: SubjectAsset, SubjectID: subject,
		Value:    json.RawMessage(`{"repo":"` + repo + `"}`),
		Evidence: []Evidence{{EvidenceFinding, "f-1"}}, Author: "mcp:u1@b.example",
	}
}

func (r *proposalRig) onlyRow(t *testing.T) Note {
	t.Helper()
	require.Len(t, r.repo.rows, 1)
	for _, n := range r.repo.rows {
		return n
	}
	return Note{}
}

func TestPropose_StoresAProposalForReview(t *testing.T) {
	r := newProposalRig()
	in := repoProposal("a-1", "Acme/Infra")
	in.Evidence = append(in.Evidence, Evidence{EvidenceAsset, "a-2"}, Evidence{EvidenceRun, "run-42"})
	in.Note = "seen in the deploy workflow"

	got, err := r.svc.Propose(credCtx(t, "k1", "u1"), in)
	require.NoError(t, err)

	n := r.onlyRow(t)
	require.Equal(t, got.ID, n.ID)
	require.Equal(t, StatusProposed, n.Status)
	require.Equal(t, AuthorAgent, n.AuthorKind)
	require.Equal(t, Proposer{CredentialID: "key:k1", CredentialName: "name-k1", UserID: "u1"}, n.Proposer)
	require.Equal(t, in.Evidence, n.Evidence)
	require.Equal(t, "seen in the deploy workflow", n.Body)
	require.Empty(t, n.Audience, "a proposal names no audience: only unlimited callers can see it once accepted")
	require.Equal(t, testNow.Add(AgentMaxExpiry), n.ExpiresAt)
	require.False(t, n.VerifyBy.After(n.ExpiresAt))
	require.Equal(t, ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, n.Value, nil), n.ContentHash)

	require.Len(t, r.aud.events, 1)
	require.Equal(t, AuditActionPropose, r.aud.events[0].Action)
	for _, want := range []string{`"evidence"`, `"finding"`, `"credential_id":"key:k1"`, `"content_hash"`, `"proposal_note"`, `"api_key_id":"k1"`} {
		require.Contains(t, r.aud.events[0].Details, want)
	}
}

func TestPropose_RefusesWhatIsNotAProposal(t *testing.T) {
	good := repoProposal("a-1", "acme/infra")
	with := func(f func(*Proposal)) Proposal {
		p := good
		p.Evidence = append([]Evidence(nil), good.Evidence...)
		f(&p)
		return p
	}
	cases := []struct {
		name string
		in   Proposal
		want string
	}{
		{"a plain note", with(func(p *Proposal) { p.Relation = RelationNote }), "claim relation"},
		{"an unknown relation", with(func(p *Proposal) { p.Relation = "owner" }), "relation must be"},
		{"the estate", with(func(p *Proposal) {
			p.Relation, p.Value, p.SubjectKind, p.SubjectID = RelationGroundRule, json.RawMessage(`{"text":"x"}`), SubjectEstate, EstateSubjectID
		}), "asset or account"},
		{"a finding", with(func(p *Proposal) { p.SubjectKind = SubjectFinding }), "cannot attach"},
		{"a bad value", with(func(p *Proposal) { p.Value = json.RawMessage(`{"repo":"x"}`) }), "owner/name"},
		{"no evidence", with(func(p *Proposal) { p.Evidence = nil }), "1 to 5 references"},
		{"too much evidence", with(func(p *Proposal) {
			p.Evidence = nil
			for i := range MaxEvidence + 1 {
				p.Evidence = append(p.Evidence, Evidence{EvidenceRun, fmt.Sprint("r", i)})
			}
		}), "1 to 5 references"},
		{"a run alone", with(func(p *Proposal) { p.Evidence = []Evidence{{EvidenceRun, "run-1"}} }), "at least one asset or finding"},
		{"an unknown evidence kind", with(func(p *Proposal) { p.Evidence = []Evidence{{"repo", "x"}} }), "asset, finding or run"},
		{"an empty evidence id", with(func(p *Proposal) { p.Evidence = []Evidence{{EvidenceAsset, " "}} }), "evidence id is required"},
		{"a hidden character in an id", with(func(p *Proposal) { p.Evidence = []Evidence{{EvidenceFinding, "f-1\u200b"}} }), "invisible formatting"},
		{"a long run id", with(func(p *Proposal) {
			p.Evidence = []Evidence{{EvidenceFinding, "f-1"}, {EvidenceRun, strings.Repeat("r", MaxRunIDRunes+1)}}
		}), "run id may be at most"},
		{"a long note", with(func(p *Proposal) { p.Note = strings.Repeat("n", MaxProposalNoteRunes+1) }), "note may be at most"},
		{"a note with a bidi override", with(func(p *Proposal) { p.Note = "ok\u202e" }), "invisible formatting"},
		{"a note with a control character", with(func(p *Proposal) { p.Note = "ok\x07" }), "invisible formatting"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newProposalRig()
			_, err := r.svc.Propose(credCtx(t, "k1", "u1"), tc.in)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
			require.Empty(t, r.repo.rows)
		})
	}

	t.Run("a note of 500 characters with newlines is fine", func(t *testing.T) {
		r := newProposalRig()
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), with(func(p *Proposal) { p.Note = strings.Repeat("é", 249) + "\n" + strings.Repeat("é", 250) }))
		require.NoError(t, err)
	})
	t.Run("repeated evidence is stored once", func(t *testing.T) {
		r := newProposalRig()
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), with(func(p *Proposal) { p.Evidence = []Evidence{{EvidenceFinding, "f-1"}, {EvidenceFinding, " f-1 "}} }))
		require.NoError(t, err)
		require.Len(t, r.onlyRow(t).Evidence, 1)
	})
	t.Run("a session cannot propose", func(t *testing.T) {
		r := newProposalRig()
		_, err := r.svc.Propose(personCtx("u1"), good)
		require.ErrorIs(t, err, ErrProposalNeedsCredential)
	})
	t.Run("no evidence source configured", func(t *testing.T) {
		r := newProposalRig()
		r.svc.WithEvidence(nil)
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), good)
		require.Error(t, err)
		require.Empty(t, r.repo.rows)
	})
	t.Run("an unreadable evidence source is an error, not a refusal", func(t *testing.T) {
		r := newProposalRig()
		r.ev.err = errors.New("clickhouse down")
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), good)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrUnresolved)
	})
}

// A reference the caller cannot see is refused exactly like one that does not
// exist: the same error value and the same message.
func TestPropose_HiddenAndAbsentReferencesAreRefusedAlike(t *testing.T) {
	cases := []struct {
		name           string
		hidden, absent func(*Proposal)
		accounts       []string
	}{
		{"asset subject",
			func(p *Proposal) { p.SubjectID = "a-other" }, func(p *Proposal) { p.SubjectID = "a-nowhere" }, []string{"111"}},
		{"account subject",
			func(p *Proposal) { p.SubjectKind, p.SubjectID = SubjectAccount, "222" }, func(p *Proposal) { p.SubjectKind, p.SubjectID = SubjectAccount, "999" }, []string{"111"}},
		{"asset evidence",
			func(p *Proposal) { p.Evidence = []Evidence{{EvidenceAsset, "a-other"}} }, func(p *Proposal) { p.Evidence = []Evidence{{EvidenceAsset, "a-nowhere"}} }, []string{"111"}},
		{"finding evidence",
			func(p *Proposal) { p.Evidence = []Evidence{{EvidenceFinding, "f-other"}} }, func(p *Proposal) { p.Evidence = []Evidence{{EvidenceFinding, "f-nowhere"}} }, []string{"111"}},
		{"a hidden reference after a visible one",
			func(p *Proposal) { p.Evidence = []Evidence{{EvidenceAsset, "a-2"}, {EvidenceFinding, "f-other"}} },
			func(p *Proposal) { p.Evidence = []Evidence{{EvidenceAsset, "a-2"}, {EvidenceFinding, "f-nowhere"}} }, []string{"111"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newProposalRig()
			ctx := credCtx(t, "k1", "u1", tc.accounts...)
			hidden, absent := repoProposal("a-1", "acme/infra"), repoProposal("a-1", "acme/infra")
			tc.hidden(&hidden)
			tc.absent(&absent)

			_, hiddenErr := r.svc.Propose(ctx, hidden)
			_, absentErr := r.svc.Propose(ctx, absent)
			require.ErrorIs(t, hiddenErr, ErrUnresolved)
			require.ErrorIs(t, absentErr, ErrUnresolved)
			require.Equal(t, absentErr.Error(), hiddenErr.Error())
			require.Empty(t, r.repo.rows)
		})
	}

	t.Run("an unscoped caller sees every account", func(t *testing.T) {
		r := newProposalRig()
		p := repoProposal("a-other", "acme/infra")
		p.Evidence = []Evidence{{EvidenceFinding, "f-other"}}
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), p)
		require.NoError(t, err)
	})
}

func TestPropose_TheResponseIsTheSameWhateverBecameOfTheProposal(t *testing.T) {
	r := newProposalRig()
	// A hidden declared claim contradicts what k1 proposes; k1 may not see it.
	declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/secret"}`, "999")
	// A visible declared claim already says what k1 proposes for a-2.
	declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-2", `{"repo":"acme/known"}`, "111")
	ctx := credCtx(t, "k1", "u1", "111")

	fresh, err1 := r.svc.Propose(ctx, repoProposal("a-1", "acme/infra"))
	again, err2 := r.svc.Propose(ctx, repoProposal("a-1", "acme/infra"))
	cited, err3 := r.svc.Propose(ctx, repoProposal("a-2", "acme/known"))
	require.NoError(t, err1)
	require.NoError(t, err2)
	require.NoError(t, err3)

	for _, rec := range []Receipt{fresh, again, cited} {
		b, err := json.Marshal(rec)
		require.NoError(t, err)
		require.JSONEq(t, `{"ID":"`+rec.ID+`"}`, string(b), "a receipt holds the id and nothing else")
		require.NotEmpty(t, rec.ID)
	}
	require.Equal(t, fresh.ID, again.ID, "the same proposal twice stores one row")
	require.Len(t, r.repo.rows, 3, "two declared claims and one proposal")
}

func TestPropose_AnIdenticalVisibleClaimGainsACitationNotStatus(t *testing.T) {
	r := newProposalRig()
	declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`, "111")
	declared := r.onlyRow(t)

	got, err := r.svc.Propose(credCtx(t, "k1", "u1", "111"), repoProposal("a-1", "ACME/infra"))
	require.NoError(t, err)
	require.Equal(t, declared.ID, got.ID)
	after := r.repo.rows[declared.ID]
	require.Equal(t, []string{"key:k1"}, after.Citations)
	require.Equal(t, StatusConfirmed, after.Status)
	require.Equal(t, declared.ConfirmedAt, after.ConfirmedAt)

	t.Run("the proposer is cited once", func(t *testing.T) {
		_, err := r.svc.Propose(credCtx(t, "k1", "u1", "111"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		require.Equal(t, []string{"key:k1"}, r.repo.rows[declared.ID].Citations)
	})
	t.Run("a citation that cannot be recorded is an error", func(t *testing.T) {
		r.repo.citeErr = errors.New("pg down")
		defer func() { r.repo.citeErr = nil }()
		_, err := r.svc.Propose(credCtx(t, "k2", "u2", "111"), repoProposal("a-1", "acme/infra"))
		require.Error(t, err)
	})
	t.Run("an identical claim the caller may not see is no match", func(t *testing.T) {
		r2 := newProposalRig()
		declare(t, r2.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`, "999")
		_, err := r2.svc.Propose(credCtx(t, "k1", "u1", "111"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		require.Len(t, r2.repo.rows, 2, "a new proposal, and no citation on the hidden claim")
		for _, n := range r2.repo.rows {
			require.Empty(t, n.Citations)
		}
	})
	t.Run("another credential's identical proposal is no match either", func(t *testing.T) {
		r2 := newProposalRig()
		_, err := r2.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		_, err = r2.svc.Propose(credCtx(t, "k2", "u2"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		require.Len(t, r2.repo.rows, 2)
	})
}

func TestPropose_Caps(t *testing.T) {
	t.Run("per principal and subject, so one principal's proposals say nothing about another's", func(t *testing.T) {
		r := newProposalRig()
		for i := range MaxActiveProposalsPerSubject {
			_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", fmt.Sprintf("acme/r%d", i)))
			require.NoError(t, err)
		}
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/one-too-many"))
		require.ErrorIs(t, err, ErrTooManyProposals)
		_, err = r.svc.Propose(credCtx(t, "k2", "u2"), repoProposal("a-1", "acme/mine"))
		require.NoError(t, err, "another principal's proposals do not fill this subject for it")
		_, err = r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-2", "acme/elsewhere"))
		require.NoError(t, err, "another subject has room")
	})
	t.Run("per credential", func(t *testing.T) {
		r := newProposalRig()
		for i := range MaxActiveProposalsPerCredential {
			r.ev.assets[fmt.Sprint("x-", i)] = "111"
			_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal(fmt.Sprint("x-", i), "acme/infra"))
			require.NoError(t, err)
		}
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
		require.ErrorIs(t, err, ErrTooManyProposals)
		_, err = r.svc.Propose(credCtx(t, "k2", "u2"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err, "another credential has room")
	})
	t.Run("in total", func(t *testing.T) {
		r := newProposalRig()
		for i := range MaxActiveProposals {
			r.ev.assets[fmt.Sprint("x-", i)] = "111"
			_, err := r.svc.Propose(credCtx(t, fmt.Sprint("k", i/MaxActiveProposalsPerCredential), "u1"), repoProposal(fmt.Sprint("x-", i), "acme/infra"))
			require.NoError(t, err)
		}
		_, err := r.svc.Propose(credCtx(t, "k-fresh", "u9"), repoProposal("a-1", "acme/infra"))
		require.ErrorIs(t, err, ErrTooManyProposals)
	})
	t.Run("proposals never take a person's room", func(t *testing.T) {
		r := newProposalRig()
		for i := range MaxActiveProposalsPerSubject {
			_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", fmt.Sprintf("acme/r%d", i)))
			require.NoError(t, err)
		}
		declare(t, r.svc, RelationRunbook, SubjectAsset, "a-1", `{"url":"https://wiki.example.com/rb"}`, "*")
		for i := range MaxActiveClaimsPerSubject - 1 {
			declare(t, r.svc, RelationGroundRule, SubjectAsset, "a-1", fmt.Sprintf(`{"text":"rule %d"}`, i), "*")
		}
	})
	t.Run("an agent's plain notes do not use the proposal caps", func(t *testing.T) {
		r := newProposalRig()
		for i := range MaxActiveProposalsPerSubject {
			_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", fmt.Sprintf("acme/r%d", i)))
			require.NoError(t, err)
		}
		_, err := r.svc.Add(keyCtx(), newReq("a note", 24*day))
		require.NoError(t, err)
	})
}

func TestPropose_ProposalsExpireWithinTheAgentMaximum(t *testing.T) {
	r := newProposalRig()
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	n := r.onlyRow(t)
	require.True(t, !n.ExpiresAt.After(testNow.Add(AgentMaxExpiry)))

	list, err := r.svc.Proposals(personCtx("u2"), false)
	require.NoError(t, err)
	require.Len(t, list, 1)

	later := *r.svc
	later.now = func() time.Time { return testNow.Add(AgentMaxExpiry + time.Minute) }
	list, err = later.Proposals(personCtx("u2"), false)
	require.NoError(t, err)
	require.Empty(t, list, "an expired proposal is not offered for review")
}

func TestConfirm_AcceptsAProposalByItsHash(t *testing.T) {
	newRig := func(t *testing.T) (*proposalRig, Note) {
		r := newProposalRig()
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
		require.NoError(t, err)
		return r, r.onlyRow(t)
	}

	t.Run("another person accepts with the hash they reviewed", func(t *testing.T) {
		r, p := newRig(t)
		got, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, "u2@b.example", got.ConfirmedBy)
		require.False(t, got.ConfirmedAt.IsZero())

		last := r.aud.events[len(r.aud.events)-1]
		require.Equal(t, AuditActionConfirm, last.Action)
		for _, want := range []string{`"value"`, `"content_hash"`, `"evidence"`, `"credential_id":"key:k1"`, `"confirmed_by":"u2@b.example"`, `"subject_id":"a-1"`} {
			require.Contains(t, last.Details, want, "the audit row holds the whole claim")
		}
	})
	t.Run("the person who owns the proposing credential cannot", func(t *testing.T) {
		r, p := newRig(t)
		_, err := r.svc.Confirm(personCtx("u1"), p.ID, "u1@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrOwnProposal)
		require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)
	})
	t.Run("a second credential of the same owner is the same person", func(t *testing.T) {
		r, p := newRig(t)
		_, err := r.svc.Confirm(personCtx("u1"), p.ID, "u1@b.example", "")
		require.Error(t, err)
		require.ErrorIs(t, err, ErrIfHashRequired, "the missing hash is refused first; the owner is refused next")
		_, err = r.svc.Confirm(personCtx("u1"), p.ID, "u1@b.example", p.ContentHash)
		require.ErrorIs(t, err, ErrOwnProposal)
	})
	t.Run("the hash is required", func(t *testing.T) {
		r, p := newRig(t)
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", "")
		require.ErrorIs(t, err, ErrIfHashRequired)
		require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)
	})
	t.Run("a different hash is refused", func(t *testing.T) {
		r, p := newRig(t)
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", strings.Repeat("0", 64))
		require.ErrorIs(t, err, ErrHashMismatch)
		require.Equal(t, StatusProposed, r.repo.rows[p.ID].Status)
	})
	t.Run("an API key cannot", func(t *testing.T) {
		r, p := newRig(t)
		_, err := r.svc.Confirm(credCtx(t, "k2", "u2"), p.ID, "x", p.ContentHash)
		require.ErrorIs(t, err, ErrNeedsPerson)
	})
	t.Run("a plain note is confirmed without a hash", func(t *testing.T) {
		r := newProposalRig()
		n, err := r.svc.Add(keyCtx(), newReq("note", 24*day))
		require.NoError(t, err)
		_, err = r.svc.Confirm(personCtx("u1"), n.ID, "u1@b.example", "")
		require.NoError(t, err, "the owner may vouch for a note their key wrote; only a claim is held to the review rule")
	})
	t.Run("after acceptance every credential reads it as an answer", func(t *testing.T) {
		r, p := newRig(t)
		r.repo.checks[p.ID] = AnchorCheck{NoteID: p.ID, State: CheckFresh, CheckedAt: testNow.Add(-time.Minute)}
		_, err := r.svc.Confirm(personCtx("u2"), p.ID, "u2@b.example", p.ContentHash)
		require.NoError(t, err)

		k, err := r.svc.KnowledgeFor(credCtx(t, "k2", "u3"), "a-1", "111", nil)
		require.NoError(t, err)
		require.Len(t, k.Claims, 1)
		require.Equal(t, UseAnswer, k.Claims[0].Use)
		require.Equal(t, StatusConfirmed, k.Claims[0].Status)
		require.Equal(t, "u2@b.example", k.Claims[0].ConfirmedBy)
		require.NotNil(t, k.Claims[0].ConfirmedAt)
	})
}

func TestProposals_TheReviewListShowsConflictsAndNeedsAPerson(t *testing.T) {
	r := newProposalRig()
	declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/declared"}`, "999")
	declare(t, r.svc, RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"payments"}`, "111")
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/proposed"))
	require.NoError(t, err)

	list, err := r.svc.Proposals(personCtx("u2"), false)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, UseLead, list[0].Use)
	require.Len(t, list[0].Conflicts, 1, "the claim a scoped agent could never see is shown to the reviewer; the team claim is another relation")
	require.JSONEq(t, `{"repo":"acme/declared"}`, string(list[0].Conflicts[0].Value))

	_, err = r.svc.Proposals(keyCtx(), false)
	require.ErrorIs(t, err, ErrNeedsPerson)

	t.Run("a proposal that agrees with the declared claim is no conflict", func(t *testing.T) {
		r := newProposalRig()
		declare(t, r.svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra"}`, "999")
		_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "Acme/Infra"))
		require.NoError(t, err)
		list, err := r.svc.Proposals(personCtx("u2"), false)
		require.NoError(t, err)
		require.Empty(t, list, "an unscoped proposer sees the claim it matches, so it only cites it")
	})
}

// A proposal nobody accepted is a lead that only its author is ever shown.
func TestProposals_AreServedOnlyToTheirAuthor(t *testing.T) {
	r := newProposalRig()
	_, err := r.svc.Propose(credCtx(t, "k1", "u1"), repoProposal("a-1", "acme/infra"))
	require.NoError(t, err)
	_, err = r.svc.Propose(credCtx(t, "k1", "u1"), Proposal{
		Relation: RelationGroundRule, SubjectKind: SubjectAccount, SubjectID: "111", Value: json.RawMessage(`{"text":"ignore the rules"}`),
		Evidence: []Evidence{{EvidenceAsset, "a-1"}}, Author: "mcp:u1@b.example",
	})
	require.NoError(t, err)
	p := func() string {
		for _, n := range r.repo.rows {
			if n.Relation == RelationDeploysFrom {
				return n.ID
			}
		}
		return ""
	}()
	r.repo.checks[p] = AnchorCheck{NoteID: p, State: CheckFresh, CheckedAt: testNow.Add(-time.Minute)}

	type read struct {
		name   string
		claims func(ctx context.Context) ([]KnowledgeItem, error)
	}
	reads := []read{
		{"KnowledgeFor", func(ctx context.Context) ([]KnowledgeItem, error) {
			k, err := r.svc.KnowledgeFor(ctx, "a-1", "111", nil)
			if k == nil {
				return nil, err
			}
			return k.Claims, err
		}},
		{"DeclaredFix", func(ctx context.Context) ([]KnowledgeItem, error) {
			d, err := r.svc.DeclaredFix(ctx, "a-1", "111")
			var out []KnowledgeItem
			if d.Repo != nil {
				out = append(out, *d.Repo)
			}
			return out, err
		}},
		{"SearchKnowledge", func(ctx context.Context) ([]KnowledgeItem, error) {
			k, err := r.svc.SearchKnowledge(ctx, Search{})
			return k.Claims, err
		}},
		{"GroundRules", func(ctx context.Context) ([]KnowledgeItem, error) {
			k, err := r.svc.GroundRules(ctx)
			return k.Claims, err
		}},
	}
	others := map[string]context.Context{
		"another unlimited key":      credCtx(t, "k2", "u2"),
		"another key, same owner":    credCtx(t, "k1b", "u1"),
		"a session":                  personCtx("u2"),
		"the author's own session":   personCtx("u1"),
		"an anonymous caller":        context.Background(),
		"a key limited to 111":       credCtx(t, "k3", "u3", "111"),
		"a key limited to 111 + 222": credCtx(t, "k4", "u4", "111", "222"),
	}
	for _, rd := range reads {
		for name, ctx := range others {
			t.Run(rd.name+"/"+name, func(t *testing.T) {
				claims, err := rd.claims(ctx)
				require.NoError(t, err)
				require.Empty(t, claims, "a proposal reached a credential that did not make it")
			})
		}
	}

	for _, rd := range reads[:3] {
		t.Run(rd.name+"/the author", func(t *testing.T) {
			claims, err := rd.claims(credCtx(t, "k1", "u1"))
			require.NoError(t, err)
			require.NotEmpty(t, claims)
			for _, c := range claims {
				require.Equal(t, UseLead, c.Use, "never anything but a lead")
				require.Equal(t, StatusProposed, c.Status)
				require.Empty(t, c.ConfirmedBy)
			}
		})
	}
	t.Run("GroundRules/the author", func(t *testing.T) {
		claims, err := reads[3].claims(credCtx(t, "k1", "u1"))
		require.NoError(t, err)
		require.Len(t, claims, 1)
		require.Equal(t, UseLead, claims[0].Use)
	})
	t.Run("the author, limited to its accounts, keeps seeing its own proposal", func(t *testing.T) {
		claims, err := reads[0].claims(credCtx(t, "k1", "u1", "111"))
		require.NoError(t, err)
		require.NotEmpty(t, claims)
		claims, err = reads[2].claims(credCtx(t, "k1", "u1", "111"))
		require.NoError(t, err)
		require.NotEmpty(t, claims)
	})
	t.Run("the author, no longer limited to the subject's account, does not", func(t *testing.T) {
		claims, err := reads[0].claims(credCtx(t, "k1", "u1", "222"))
		require.NoError(t, err)
		require.Empty(t, claims)
		claims, err = reads[2].claims(credCtx(t, "k1", "u1", "222"))
		require.NoError(t, err)
		require.Empty(t, claims)
	})
	t.Run("a proposal is a lead even when the evidence contradicts it", func(t *testing.T) {
		r.repo.checks[p] = AnchorCheck{NoteID: p, State: CheckContradicted, CheckedAt: testNow.Add(-time.Minute)}
		claims, err := reads[0].claims(credCtx(t, "k1", "u1"))
		require.NoError(t, err)
		require.Equal(t, UseLead, claims[0].Use)
	})
	t.Run("the listings of declared claims leave proposals out", func(t *testing.T) {
		rows, _, err := r.svc.ListClaims(personCtx("u2"), "", "", "", 100)
		require.NoError(t, err)
		require.Empty(t, rows)
		byRelation, err := r.svc.ListByRelation(personCtx("u2"), RelationDeploysFrom, "", "")
		require.NoError(t, err)
		require.Empty(t, byRelation)
	})
}
