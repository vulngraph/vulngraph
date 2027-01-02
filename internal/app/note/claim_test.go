package note

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func scopeOf(t *testing.T, accounts ...string) estatescope.Scope {
	t.Helper()
	s, ok := estatescope.New(accounts)
	require.True(t, ok)
	return s
}

func claimReq(relation, kind, id, value string) NewNote {
	return NewNote{
		SubjectKind: kind, SubjectID: id, Author: "alice@example.com", Relation: relation,
		Value: json.RawMessage(value), ExpiresAt: testNow.Add(200 * day),
	}
}

func TestAdd_ClaimValues(t *testing.T) {
	long := strings.Repeat("a", MaxClaimFieldRunes+1)
	cases := []struct {
		name     string
		relation string
		kind     string
		id       string
		value    string
		want     string // canonical value, or "" when invalid
		detail   string
	}{
		{"deploys_from full", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/infra","path":"stacks/db","ref":"main"}`, `{"repo":"acme/infra","path":"stacks/db","ref":"main"}`, ""},
		{"deploys_from repo only", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":" acme/infra "}`, `{"repo":"acme/infra"}`, ""},
		{"module_source on account", RelationModuleSource, SubjectAccount, "123456789012", `{"repo":"acme/modules"}`, `{"repo":"acme/modules"}`, ""},
		{"repo not owner/name", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"infra"}`, "", "owner/name"},
		{"repo with url", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"https://github.com/acme/infra"}`, "", "owner/name"},
		{"path dot", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","path":"."}`, "", "whole repo"},
		{"path dot slash", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","path":"./"}`, "", "whole repo"},
		{"path absolute", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","path":"/etc"}`, "", "relative"},
		{"path dotdot", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","path":"x/../../y"}`, "", "relative"},
		{"path backslash", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","path":"x\\y"}`, "", "relative"},
		{"ref with space", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","ref":"a b"}`, "", "ref"},
		{"unknown field", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b","extra":1}`, "", "does not match"},
		{"missing value", RelationDeploysFrom, SubjectAsset, "a-1", ``, "", "value is required"},
		{"null value", RelationDeploysFrom, SubjectAsset, "a-1", `null`, "", "value is required"},
		{"two objects", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"x"} {"team":"y"}`, "", "one JSON object"},
		{"team", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"payments"}`, `{"team":"payments"}`, ""},
		{"team empty", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":" "}`, "", "team is required"},
		{"team too long", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"` + long + `"}`, "", "at most 256"},
		{"team control char", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"a\nb"}`, "", "control"},
		{"reviewers list", RelationReviewers, SubjectAsset, "a-1", `{"teams":["a","b"]}`, `{"teams":["a","b"]}`, ""},
		{"reviewers empty", RelationReviewers, SubjectAsset, "a-1", `{"teams":[]}`, "", "1 to"},
		{"reviewers single team key", RelationReviewers, SubjectAsset, "a-1", `{"team":"a"}`, "", "does not match"},
		{"runbook https", RelationRunbook, SubjectAsset, "a-1", `{"url":"https://wiki.example.com/rb"}`, `{"url":"https://wiki.example.com/rb"}`, ""},
		{"runbook http", RelationRunbook, SubjectAsset, "a-1", `{"url":"http://wiki.example.com/rb"}`, "", "https"},
		{"runbook js", RelationRunbook, SubjectAsset, "a-1", `{"url":"javascript:alert(1)"}`, "", "https"},
		{"runbook credentials", RelationRunbook, SubjectAsset, "a-1", `{"url":"https://u:p@wiki.example.com"}`, "", "https"},
		{"tracker", RelationTracker, SubjectAsset, "a-1", `{"system":"jira","key":"SEC-12"}`, `{"system":"jira","key":"SEC-12"}`, ""},
		{"tracker bad system", RelationTracker, SubjectAsset, "a-1", `{"system":"trello","key":"x"}`, "", "system must be"},
		{"escalation", RelationEscalation, SubjectEstate, "estate", `{"channel":"#sec-oncall"}`, `{"channel":"#sec-oncall"}`, ""},
		{"ground rule", RelationGroundRule, SubjectEstate, "estate", `{"text":"prod changes need two reviewers"}`, `{"text":"prod changes need two reviewers"}`, ""},
		{"ground rule 500 runes", RelationGroundRule, SubjectEstate, "estate", `{"text":"` + strings.Repeat("é", 500) + `"}`, `{"text":"` + strings.Repeat("é", 500) + `"}`, ""},
		{"ground rule 501 runes", RelationGroundRule, SubjectEstate, "estate", `{"text":"` + strings.Repeat("é", 501) + `"}`, "", "at most 500"},
		{"ground rule empty", RelationGroundRule, SubjectEstate, "estate", `{"text":""}`, "", "text is required"},
		{"deploys_from on estate", RelationDeploysFrom, SubjectEstate, "estate", `{"repo":"a/b"}`, "", "cannot attach"},
		{"team on finding", RelationAccountableTeam, SubjectFinding, "f-1", `{"team":"a"}`, "", "cannot attach"},
		{"tracker on finding", RelationTracker, SubjectFinding, "f-1", `{"system":"github","key":"1"}`, "", "cannot attach"},
		{"ground rule on finding", RelationGroundRule, SubjectFinding, "f-1", `{"text":"x"}`, "", "cannot attach"},
		{"repo dot name", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/.."}`, "", "owner/name"},
		{"repo single dot name", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/."}`, "", "owner/name"},
		{"repo dotdot owner", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"../x"}`, "", "owner/name"},
		{"repo dot owner", RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"./x"}`, "", "owner/name"},
		{"team with right-to-left override", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"pay\u202Ements"}`, "", "invisible"},
		{"team with zero-width space", RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"pay\u200Bments"}`, "", "invisible"},
		{"channel with bom", RelationEscalation, SubjectEstate, "estate", `{"channel":"\ufeff#sec"}`, "", "invisible"},
		{"ground rule with zero-width space", RelationGroundRule, SubjectEstate, "estate", `{"text":"a\u200Bb"}`, "", "invisible"},
		{"ground rule with bidi override", RelationGroundRule, SubjectEstate, "estate", `{"text":"a\u202Eb"}`, "", "invisible"},
		{"ground rule with escape char", RelationGroundRule, SubjectEstate, "estate", `{"text":"a\u001bb"}`, "", "invisible"},
		{"ground rule with newline", RelationGroundRule, SubjectEstate, "estate", `{"text":"line one\nline two"}`, `{"text":"line one\nline two"}`, ""},
		{"ground rule with tab", RelationGroundRule, SubjectEstate, "estate", `{"text":"a\tb"}`, "", "invisible"},
		{"estate wrong id", RelationGroundRule, SubjectEstate, "other", `{"text":"x"}`, "", "estate"},
		{"account bad id", RelationRunbook, SubjectAccount, "bad id!", `{"url":"https://a.example.com"}`, "", "account id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			got, err := svc.Add(context.Background(), claimReq(tc.relation, tc.kind, tc.id, tc.value))
			if tc.want == "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.detail)
				return
			}
			require.NoError(t, err)
			require.JSONEq(t, tc.want, string(got.Value))
			require.Equal(t, StatusConfirmed, got.Status, "a person's claim is confirmed at creation")
			require.Equal(t, AuthorPerson, got.AuthorKind)
		})
	}
}

func TestEnvironmentClaim(t *testing.T) {
	for _, tc := range []struct {
		name, kind, id, value, want, detail string
	}{
		{"custom prod", SubjectAsset, "a-1", `{"label":" customer-dedicated ","tier":"prod"}`, `{"label":"customer-dedicated","tier":"prod"}`, ""},
		{"qa account", SubjectAccount, "111", `{"label":"qa","tier":"staging"}`, `{"label":"qa","tier":"staging"}`, ""},
		{"sandbox", SubjectAsset, "a-1", `{"label":"sandbox","tier":"dev"}`, `{"label":"sandbox","tier":"dev"}`, ""},
		{"64 unicode characters", SubjectAsset, "a-1", `{"label":"` + strings.Repeat("é", 64) + `","tier":"prod"}`, `{"label":"` + strings.Repeat("é", 64) + `","tier":"prod"}`, ""},
		{"65 characters", SubjectAsset, "a-1", `{"label":"` + strings.Repeat("a", 65) + `","tier":"prod"}`, "", "at most 64"},
		{"omitted label", SubjectAsset, "a-1", `{"tier":"prod"}`, "", "label and tier"},
		{"omitted tier", SubjectAsset, "a-1", `{"label":"qa"}`, "", "label and tier"},
		{"empty label", SubjectAsset, "a-1", `{"label":" ","tier":"prod"}`, "", "label and tier"},
		{"control within label", SubjectAsset, "a-1", `{"label":"qa\nb","tier":"dev"}`, "", "control"},
		{"control at label edge", SubjectAsset, "a-1", `{"label":"qa\t","tier":"dev"}`, "", "control"},
		{"invisible label", SubjectAsset, "a-1", `{"label":"qa\u200b","tier":"dev"}`, "", "invisible"},
		{"bad tier", SubjectAsset, "a-1", `{"label":"qa","tier":"qa"}`, "", "tier must be"},
		{"tier case", SubjectAsset, "a-1", `{"label":"qa","tier":"PROD"}`, "", "tier must be"},
		{"tier spaces", SubjectAsset, "a-1", `{"label":"qa","tier":" prod "}`, "", "tier must be"},
		{"unknown field", SubjectAsset, "a-1", `{"label":"qa","tier":"dev","extra":true}`, "", "does not match"},
		{"non-string field", SubjectAsset, "a-1", `{"label":7,"tier":"dev"}`, "", "does not match"},
		{"estate", SubjectEstate, "estate", `{"label":"qa","tier":"staging"}`, "", "cannot attach"},
		{"repo", SubjectRepo, "example/repo", `{"label":"qa","tier":"staging"}`, "", "cannot attach"},
		{"finding", SubjectFinding, "f-1", `{"label":"qa","tier":"staging"}`, "", "cannot attach"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			got, err := svc.Add(context.Background(), claimReq(RelationEnvironment, tc.kind, tc.id, tc.value))
			if tc.detail != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.detail)
				return
			}
			require.NoError(t, err)
			require.JSONEq(t, tc.want, string(got.Value))
			require.Equal(t, testNow.Add(DefaultVerifyAfter), got.VerifyBy)
			require.False(t, NeedsCheck(got))
			require.Equal(t, UseAnswer, Use(got, nil, testNow, CheckFreshWithin))
			require.Equal(t, UseVerifyFirst, Use(got, nil, got.VerifyBy, CheckFreshWithin))
			require.Equal(t, UseWithheld, Use(got, nil, got.ExpiresAt, CheckFreshWithin))
		})
	}
}

func TestEnvironmentProposalNeedsIndependentConfirmation(t *testing.T) {
	for _, tc := range []struct{ kind, id string }{{SubjectAsset, "a-1"}, {SubjectAccount, "111"}} {
		t.Run(tc.kind, func(t *testing.T) {
			r := newProposalRig()
			in := Proposal{Relation: RelationEnvironment, SubjectKind: tc.kind, SubjectID: tc.id,
				Value:    json.RawMessage(`{"label":"customer-dedicated","tier":"prod"}`),
				Evidence: []Evidence{{EvidenceAsset, "a-1"}}, Author: "mcp:u1@b.example"}
			_, err := r.svc.Propose(credCtx(t, "k1", "u1"), in)
			require.NoError(t, err)
			proposed := r.onlyRow(t)
			require.Equal(t, StatusProposed, proposed.Status)
			require.Equal(t, testNow.Add(AgentMaxExpiry), proposed.ExpiresAt)
			require.Equal(t, proposed.ExpiresAt, proposed.VerifyBy)
			require.False(t, NeedsCheck(proposed))
			require.Equal(t, UseLead, Use(proposed, nil, testNow, CheckFreshWithin))
			own, err := r.svc.KnowledgeFor(credCtx(t, "k1", "u1"), "a-1", "111", nil)
			require.NoError(t, err)
			require.Len(t, own.Claims, 1)
			require.Equal(t, UseLead, own.Claims[0].Use)
			other, err := r.svc.KnowledgeFor(credCtx(t, "k2", "u2"), "a-1", "111", nil)
			require.NoError(t, err)
			require.Nil(t, other)
			_, err = r.svc.Confirm(personCtx("u1"), proposed.ID, "u1@b.example", proposed.ContentHash)
			require.ErrorIs(t, err, ErrOwnProposal)
			confirmed, err := r.svc.Confirm(personCtx("u2"), proposed.ID, "u2@b.example", proposed.ContentHash)
			require.NoError(t, err)
			require.Equal(t, StatusConfirmed, confirmed.Status)
			require.Equal(t, UseAnswer, Use(confirmed, nil, testNow, CheckFreshWithin))
			other, err = r.svc.KnowledgeFor(credCtx(t, "k2", "u2"), "a-1", "111", nil)
			require.NoError(t, err)
			require.Len(t, other.Claims, 1)
			require.Equal(t, UseAnswer, other.Claims[0].Use)
		})
	}
}

func TestAdd_ClaimRejectsBodyAndNoteRejectsClaimFields(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	withBody := claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com"}`)
	withBody.Body = "x"
	_, err := svc.Add(context.Background(), withBody)
	require.ErrorAs(t, err, &InvalidClaimError{})

	plain := newReq("hello", 10*day)
	plain.Audience = []string{"*"}
	_, err = svc.Add(context.Background(), plain)
	require.ErrorAs(t, err, &InvalidClaimError{})

	acct := newReq("hello", 10*day)
	acct.SubjectKind, acct.SubjectID = SubjectAccount, "123"
	_, err = svc.Add(context.Background(), acct)
	require.ErrorIs(t, err, ErrInvalidSubjectKind, "a plain note attaches to an asset or a finding")

	bad := claimReq("mystery", SubjectAsset, "a-1", `{}`)
	_, err = svc.Add(context.Background(), bad)
	require.ErrorIs(t, err, ErrInvalidRelation)
}

func TestAdd_ClaimNeedsPerson(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	_, err := svc.Add(keyCtx(), claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com"}`))
	require.ErrorIs(t, err, ErrClaimNeedsPerson)

	agent := claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com"}`)
	agent.Agent = true
	_, err = svc.Add(context.Background(), agent)
	require.ErrorIs(t, err, ErrClaimNeedsPerson)
}

func TestAdd_ClaimAudience(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
		bad  bool
	}{
		{"none", nil, []string{}, false},
		{"sorted and deduplicated", []string{"222", " 111 ", "222"}, []string{"111", "222"}, false},
		{"star wins", []string{"111", "*"}, []string{"*"}, false},
		{"not an account id", []string{"a b"}, nil, true},
		{"empty entry", []string{""}, nil, true},
		{"too many", func() []string {
			out := make([]string, MaxAudienceEntries+1)
			for i := range out {
				out[i] = "acct" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + strings.Repeat("1", i/26)
			}
			return out
		}(), nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			req := claimReq(RelationRunbook, SubjectEstate, "estate", `{"url":"https://a.example.com"}`)
			req.Audience = tc.in
			got, err := svc.Add(context.Background(), req)
			if tc.bad {
				require.ErrorAs(t, err, &InvalidClaimError{})
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got.Audience)
		})
	}
}

func TestAdd_ClaimVerifyBy(t *testing.T) {
	cases := []struct {
		name     string
		expires  time.Duration
		verifyBy time.Duration // 0 = not given
		want     time.Duration
		bad      bool
	}{
		{"defaults to 90 days", 200 * day, 0, 90 * day, false},
		{"default never passes expiry", 30 * day, 0, 30 * day, false},
		{"given", 200 * day, 10 * day, 10 * day, false},
		{"equal to expiry", 200 * day, 200 * day, 200 * day, false},
		{"after expiry", 100 * day, 101 * day, 0, true},
		{"in the past", 200 * day, -day, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := clockedService(newFakeRepo())
			req := claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com"}`)
			req.ExpiresAt = testNow.Add(tc.expires)
			if tc.verifyBy != 0 {
				req.VerifyBy = testNow.Add(tc.verifyBy)
			}
			got, err := svc.Add(context.Background(), req)
			if tc.bad {
				require.ErrorAs(t, err, &InvalidClaimError{})
				return
			}
			require.NoError(t, err)
			require.Equal(t, testNow.Add(tc.want), got.VerifyBy)
		})
	}
}

func TestAdd_ClaimKeepsNoteExpiryRules(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	req := claimReq(RelationRunbook, SubjectAsset, "a-1", `{"url":"https://a.example.com"}`)
	req.ExpiresAt = testNow.Add(400 * day)
	_, err := svc.Add(context.Background(), req)
	require.ErrorIs(t, err, ErrExpiryTooFar)
	req.ExpiresAt = time.Time{}
	_, err = svc.Add(context.Background(), req)
	require.ErrorIs(t, err, ErrMissingExpiry)
}

func TestContentHash(t *testing.T) {
	v := json.RawMessage(`{"repo":"a/b"}`)
	base := ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, v, []string{"1", "2"})
	require.Len(t, base, 64)
	require.Equal(t, base, ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, v, []string{"2", "1"}), "audience order does not matter")
	for name, other := range map[string]string{
		"kind":     ContentHash(SubjectAccount, "a-1", RelationDeploysFrom, v, []string{"1", "2"}),
		"id":       ContentHash(SubjectAsset, "a-2", RelationDeploysFrom, v, []string{"1", "2"}),
		"relation": ContentHash(SubjectAsset, "a-1", RelationModuleSource, v, []string{"1", "2"}),
		"value":    ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, json.RawMessage(`{"repo":"a/c"}`), []string{"1", "2"}),
		"audience": ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, v, []string{"1"}),
	} {
		require.NotEqual(t, base, other, name)
	}

	require.Equal(t,
		ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, json.RawMessage(`{"repo":"Acme/Infra"}`), nil),
		ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, json.RawMessage(`{"repo":"acme/infra"}`), nil), "repo names are case-insensitive")
	require.Equal(t,
		ContentHash(SubjectAsset, "a-1", RelationReviewers, json.RawMessage(`{"teams":["b","a","b"]}`), nil),
		ContentHash(SubjectAsset, "a-1", RelationReviewers, json.RawMessage(`{"teams":["a","b"]}`), nil), "reviewer teams are a set")
	require.NotEqual(t,
		ContentHash(SubjectAsset, "a-1", RelationReviewers, json.RawMessage(`{"teams":["a"]}`), nil),
		ContentHash(SubjectAsset, "a-1", RelationReviewers, json.RawMessage(`{"teams":["a","b"]}`), nil))
	require.NotEqual(t,
		ContentHash(SubjectAsset, "a-1", RelationRunbook, json.RawMessage(`{"url":"https://A.example.com"}`), nil),
		ContentHash(SubjectAsset, "a-1", RelationRunbook, json.RawMessage(`{"url":"https://a.example.com"}`), nil), "only repos are case-folded")

	svc, _ := clockedService(newFakeRepo())
	got, err := svc.Add(context.Background(), claimReq(RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"a/b"}`))
	require.NoError(t, err)
	require.Equal(t, ContentHash(SubjectAsset, "a-1", RelationDeploysFrom, got.Value, got.Audience), got.ContentHash)
	plain, err := svc.Add(context.Background(), newReq("x", 5*day))
	require.NoError(t, err)
	require.Empty(t, plain.ContentHash)
	require.True(t, plain.VerifyBy.IsZero(), "a plain note has no verify_by")
}

func TestVisible(t *testing.T) {
	asset := func(aud ...string) Note { return Note{SubjectKind: SubjectAsset, SubjectID: "a-1", Audience: aud} }
	account := func(id string, aud ...string) Note {
		return Note{SubjectKind: SubjectAccount, SubjectID: id, Audience: aud}
	}
	estate := func(aud ...string) Note {
		return Note{SubjectKind: SubjectEstate, SubjectID: EstateSubjectID, Audience: aud}
	}
	finding := Note{SubjectKind: SubjectFinding, SubjectID: "f-1", Audience: []string{"*"}}

	cases := []struct {
		name         string
		n            Note
		scoped       bool
		accounts     []string
		assetAccount string
		want         bool
	}{
		{"unscoped sees an unscoped-only claim", asset(), false, nil, "111", true},
		{"unscoped sees account claim", account("111"), false, nil, "", true},
		{"unscoped sees finding claim", finding, false, nil, "", true},
		{"scoped, empty audience: nothing", asset(), true, []string{"111"}, "111", false},
		{"scoped, empty audience estate: nothing", estate(), true, []string{"111"}, "", false},
		{"scoped, audience has caller account", asset("111"), true, []string{"111"}, "111", true},
		{"scoped, audience has another account", asset("222"), true, []string{"111"}, "111", false},
		{"scoped, star audience", asset("*"), true, []string{"111"}, "111", true},
		{"scoped, in audience but asset account out of scope", asset("111"), true, []string{"111"}, "222", false},
		{"scoped, star but asset account out of scope", asset("*"), true, []string{"111"}, "222", false},
		{"scoped, asset account unknown", asset("*"), true, []string{"111"}, "", false},
		{"scoped, audience matches one of several accounts", asset("222"), true, []string{"111", "222"}, "111", true},
		{"scoped, account claim in scope", account("111", "111"), true, []string{"111"}, "", true},
		{"scoped, account claim out of scope", account("222", "*"), true, []string{"111"}, "", false},
		{"scoped, account claim in scope but not in audience", account("111", "222"), true, []string{"111", "333"}, "", false},
		{"scoped, estate star", estate("*"), true, []string{"111"}, "", true},
		{"scoped, estate audience has caller", estate("111"), true, []string{"111"}, "", true},
		{"scoped, estate audience elsewhere", estate("222"), true, []string{"111"}, "", false},
		{"scoped, finding never visible", finding, true, []string{"111"}, "111", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var scope estatescope.Scope
			if tc.scoped {
				scope = scopeOf(t, tc.accounts...)
			}
			require.Equal(t, tc.want, Visible(tc.n, scope, tc.scoped, tc.assetAccount))
		})
	}

	t.Run("a zero scope sees nothing", func(t *testing.T) {
		require.False(t, Visible(asset("*"), estatescope.Scope{}, true, "111"))
		require.False(t, Visible(estate("*"), estatescope.Scope{}, true, ""))
	})
}

func TestUse(t *testing.T) {
	now := testNow
	within := 3 * time.Hour
	claim := func(rel, kind string) Note {
		return Note{
			SubjectKind: kind, Relation: rel, Status: StatusConfirmed,
			ExpiresAt: now.Add(100 * day), VerifyBy: now.Add(30 * day),
		}
	}
	withStatus := func(n Note, s string) Note { n.Status = s; return n }
	verifyBy := func(n Note, at time.Time) Note { n.VerifyBy = at; return n }
	expires := func(n Note, at time.Time) Note { n.ExpiresAt = at; return n }
	check := func(state string, age time.Duration) *AnchorCheck {
		return &AnchorCheck{State: state, CheckedAt: now.Add(-age)}
	}

	asset := claim(RelationDeploysFrom, SubjectAsset)
	cases := []struct {
		name  string
		n     Note
		check *AnchorCheck
		want  string
	}{
		{"asset claim, fresh recent check", asset, check(CheckFresh, time.Hour), UseAnswer},
		{"asset claim, check exactly at the freshness limit", asset, check(CheckFresh, within), UseAnswer},
		{"asset claim, check just past the limit", asset, check(CheckFresh, within+time.Second), UseVerifyFirst},
		{"asset claim, never checked", asset, nil, UseVerifyFirst},
		{"asset claim, check with zero time", asset, &AnchorCheck{State: CheckFresh}, UseVerifyFirst},
		{"asset claim, contradicted", asset, check(CheckContradicted, time.Hour), UseVerifyFirst},
		{"asset claim, contradicted and stale", asset, check(CheckContradicted, 10*time.Hour), UseVerifyFirst},
		{"asset claim, missing", asset, check(CheckMissing, time.Hour), UseWithheld},
		{"asset claim, unknown", asset, check(CheckUnknown, time.Hour), UseWithheld},
		{"asset claim, state not recognised", asset, check("", time.Hour), UseWithheld},
		{"asset claim, state invented", asset, check("fine", time.Hour), UseWithheld},
		{"asset claim, the retired changed state", asset, check("changed", time.Hour), UseWithheld},
		{"asset claim, check stamped a minute ahead is tolerated", asset, check(CheckFresh, -time.Minute), UseAnswer},
		{"asset claim, check stamped 5 minutes ahead is tolerated", asset, check(CheckFresh, -5*time.Minute), UseAnswer},
		{"asset claim, check stamped over 5 minutes ahead", asset, check(CheckFresh, -5*time.Minute-time.Second), UseVerifyFirst},
		{"asset claim, check stamped a day ahead", asset, check(CheckFresh, -day), UseVerifyFirst},
		{"asset claim, missing and verify_by passed", verifyBy(asset, now.Add(-time.Hour)), check(CheckMissing, time.Hour), UseWithheld},
		{"asset claim, verify_by passed", verifyBy(asset, now.Add(-time.Hour)), check(CheckFresh, time.Hour), UseVerifyFirst},
		{"asset claim, verify_by is now", verifyBy(asset, now), check(CheckFresh, time.Hour), UseVerifyFirst},
		{"asset claim, no verify_by", verifyBy(asset, time.Time{}), check(CheckFresh, time.Hour), UseVerifyFirst},
		{"asset claim, expired", expires(asset, now.Add(-time.Second)), check(CheckFresh, time.Hour), UseWithheld},
		{"asset claim, expires now", expires(asset, now), check(CheckFresh, time.Hour), UseWithheld},
		{"asset claim, proposed and fresh", withStatus(asset, StatusProposed), check(CheckFresh, time.Hour), UseLead},
		{"asset claim, proposed and unchecked", withStatus(asset, StatusProposed), nil, UseLead},
		{"asset claim, proposed and contradicted", withStatus(asset, StatusProposed), check(CheckContradicted, time.Hour), UseLead},
		{"asset claim, proposed and missing", withStatus(asset, StatusProposed), check(CheckMissing, time.Hour), UseWithheld},
		{"module_source needs a check", claim(RelationModuleSource, SubjectAsset), nil, UseVerifyFirst},
		{"accountable_team needs a check", claim(RelationAccountableTeam, SubjectAsset), nil, UseVerifyFirst},
		{"reviewers needs a check", claim(RelationReviewers, SubjectAsset), nil, UseVerifyFirst},
		{"reviewers fresh", claim(RelationReviewers, SubjectAsset), check(CheckFresh, time.Minute), UseAnswer},
		{"asset runbook needs no check", claim(RelationRunbook, SubjectAsset), nil, UseAnswer},
		{"asset ground rule needs no check", claim(RelationGroundRule, SubjectAsset), nil, UseAnswer},
		{"account deploys_from, never checked", claim(RelationDeploysFrom, SubjectAccount), nil, UseVerifyFirst},
		{"account module_source, never checked", claim(RelationModuleSource, SubjectAccount), nil, UseVerifyFirst},
		{"account accountable_team, never checked", claim(RelationAccountableTeam, SubjectAccount), nil, UseVerifyFirst},
		{"account reviewers, never checked", claim(RelationReviewers, SubjectAccount), nil, UseVerifyFirst},
		{"account deploys_from, fresh recent check", claim(RelationDeploysFrom, SubjectAccount), check(CheckFresh, time.Minute), UseAnswer},
		{"account accountable_team, fresh recent check", claim(RelationAccountableTeam, SubjectAccount), check(CheckFresh, time.Minute), UseAnswer},
		{"account reviewers, fresh recent check", claim(RelationReviewers, SubjectAccount), check(CheckFresh, time.Minute), UseAnswer},
		{"account claim, check exactly at the freshness limit", claim(RelationDeploysFrom, SubjectAccount), check(CheckFresh, within), UseAnswer},
		{"account claim, check just past the limit", claim(RelationDeploysFrom, SubjectAccount), check(CheckFresh, within+time.Second), UseVerifyFirst},
		{"account claim, check stamped over 5 minutes ahead", claim(RelationDeploysFrom, SubjectAccount), check(CheckFresh, -5*time.Minute-time.Second), UseVerifyFirst},
		{"account claim, fresh but verify_by passed", verifyBy(claim(RelationDeploysFrom, SubjectAccount), now.Add(-time.Hour)), check(CheckFresh, time.Minute), UseVerifyFirst},
		{"account claim, contradicted", claim(RelationDeploysFrom, SubjectAccount), check(CheckContradicted, time.Minute), UseVerifyFirst},
		{"account claim, unknown is verify_first, not withheld", claim(RelationDeploysFrom, SubjectAccount), check(CheckUnknown, time.Minute), UseVerifyFirst},
		{"account claim, state invented", claim(RelationDeploysFrom, SubjectAccount), check("fine", time.Minute), UseVerifyFirst},
		{"account claim, fresh and proposed", withStatus(claim(RelationDeploysFrom, SubjectAccount), StatusProposed), check(CheckFresh, time.Minute), UseLead},
		{"account accountable_team, expired", expires(claim(RelationAccountableTeam, SubjectAccount), now.Add(-day)), nil, UseWithheld},
		{"account runbook needs no check", claim(RelationRunbook, SubjectAccount), nil, UseAnswer},
		{"account escalation, verify_by passed", verifyBy(claim(RelationEscalation, SubjectAccount), now.Add(-day)), nil, UseVerifyFirst},
		{"account tracker, proposed", withStatus(claim(RelationTracker, SubjectAccount), StatusProposed), nil, UseLead},
		{"estate ground rule", claim(RelationGroundRule, SubjectEstate), nil, UseAnswer},
		{"estate ground rule, verify_by passed", verifyBy(claim(RelationGroundRule, SubjectEstate), now.Add(-day)), nil, UseVerifyFirst},
		{"estate ground rule, proposed and overdue", withStatus(verifyBy(claim(RelationGroundRule, SubjectEstate), now.Add(-day)), StatusProposed), nil, UseLead},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, Use(tc.n, tc.check, now, within))
		})
	}
}

func TestUse_UnknownNeverAnswers(t *testing.T) {
	now := testNow
	n := Note{SubjectKind: SubjectAsset, Relation: RelationDeploysFrom, Status: StatusConfirmed, ExpiresAt: now.Add(day), VerifyBy: now.Add(day)}
	for _, state := range []string{"", CheckUnknown, CheckMissing, CheckContradicted, "x"} {
		require.NotEqual(t, UseAnswer, Use(n, &AnchorCheck{State: state, CheckedAt: now}, now, time.Hour), state)
	}
	require.NotEqual(t, UseAnswer, Use(n, nil, now, time.Hour))
	n.SubjectKind = SubjectAccount
	for _, state := range []string{"", CheckUnknown, CheckMissing, CheckContradicted, "x"} {
		require.NotEqual(t, UseAnswer, Use(n, &AnchorCheck{State: state, CheckedAt: now}, now, time.Hour), "account "+state)
	}
	require.NotEqual(t, UseAnswer, Use(n, nil, now, time.Hour))
}

func TestNextCheck(t *testing.T) {
	t0 := testNow
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)

	first := NextCheck("n1", nil, Observation{State: CheckFresh, Reason: "agrees"}, t0)
	require.Equal(t, AnchorCheck{NoteID: "n1", State: CheckFresh, Reason: "agrees", CheckedAt: t0, ChangedAt: t0}, first)

	same := NextCheck("n1", &first, Observation{State: CheckFresh}, t1)
	require.Equal(t, t1, same.CheckedAt)
	require.Equal(t, t0, same.ChangedAt, "changed_at moves only when the state does")

	contradicted := NextCheck("n1", &same, Observation{State: CheckContradicted, Reason: "other repo"}, t2)
	require.Equal(t, CheckContradicted, contradicted.State)
	require.Equal(t, t2, contradicted.ChangedAt)

	back := NextCheck("n1", &contradicted, Observation{State: CheckFresh}, t2.Add(time.Hour))
	require.Equal(t, CheckFresh, back.State, "the state is computed from the evidence each time, never latched")

	for _, state := range []string{"", "changed", "bogus", CheckUnknown} {
		require.Equal(t, CheckUnknown, NextCheck("n1", &first, Observation{State: state}, t1).State, "%q is not a state the evidence can earn", state)
	}
	require.Equal(t, CheckMissing, NextCheck("n1", nil, Observation{State: CheckMissing}, t0).State)
}
