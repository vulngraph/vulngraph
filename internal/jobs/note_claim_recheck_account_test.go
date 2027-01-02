package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeClaimAccounts struct {
	att   map[string]asset.AccountAttribution
	err   error
	calls map[string]int
}

func (f *fakeClaimAccounts) AccountAttribution(_ context.Context, account string) (asset.AccountAttribution, error) {
	f.calls[account]++
	if f.err != nil {
		return asset.AccountAttribution{}, f.err
	}
	att, ok := f.att[account]
	if !ok {
		return asset.AccountAttribution{}, fmt.Errorf("AccountAttribution: %w", asset.ErrNoRollup)
	}
	return att, nil
}

func accountClaimOn(id, account, relation, value string) note.Note {
	return note.Note{ID: id, SubjectKind: note.SubjectAccount, SubjectID: account, Relation: relation, Value: json.RawMessage(value)}
}

func accountAttribution(groups ...asset.AttributionGroup) asset.AccountAttribution {
	return asset.AccountAttribution{NewestSeen: recheckNow.Add(-time.Hour), Groups: groups}
}

func newAccountFixture() (*NoteClaimRecheckWorker, *fakeClaimStore, *fakeClaimAccounts) {
	w, store, _ := newRecheckFixture()
	accounts := &fakeClaimAccounts{att: map[string]asset.AccountAttribution{}, calls: map[string]int{}}
	w.accounts = accounts
	return w, store, accounts
}

func TestNoteClaimRecheck_AccountClaimsFollowTheAccountsIaC(t *testing.T) {
	w, store, accounts := newAccountFixture()
	store.claims = []note.Note{
		accountClaimOn("c1", "111", note.RelationDeploysFrom, `{"repo":"acme/infra"}`),
		accountClaimOn("c2", "111", note.RelationAccountableTeam, `{"team":"payments"}`),
		accountClaimOn("c3", "111", note.RelationModuleSource, `{"repo":"acme/modules"}`),
	}
	accounts.att["111"] = accountAttribution(
		asset.AttributionGroup{Repo: "acme/infra", Team: "payments", Resources: 90},
		asset.AttributionGroup{Repo: "acme/other", Team: "data", Resources: 10},
	)
	require.NoError(t, recheck(t, w))

	require.Equal(t, note.CheckFresh, store.checks["c1"].State)
	require.Equal(t, note.CheckFresh, store.checks["c2"].State)
	require.Equal(t, note.CheckContradicted, store.checks["c3"].State)
	require.Contains(t, store.checks["c3"].Reason, "only 0%")
	require.Equal(t, 1, accounts.calls["111"], "claims on one account share one read")

	t.Run("the evidence moving away is contradicted on the next run", func(t *testing.T) {
		advance(time.Hour)
		accounts.att["111"] = accountAttribution(asset.AttributionGroup{Repo: "acme/other", Team: "data", Resources: 100})
		require.NoError(t, recheck(t, w))
		require.Equal(t, note.CheckContradicted, store.checks["c1"].State)
		require.Equal(t, note.CheckContradicted, store.checks["c2"].State)
	})
}

func TestNoteClaimRecheck_AccountClaimNeverFreshOnUnreadEvidence(t *testing.T) {
	claim := accountClaimOn("c1", "111", note.RelationDeploysFrom, `{"repo":"acme/infra"}`)
	cases := []struct {
		name  string
		setup func(*fakeClaimAccounts)
		w     func(*NoteClaimRecheckWorker)
		want  string
		state string
	}{
		{"read error", func(a *fakeClaimAccounts) { a.err = errors.New("clickhouse down") }, nil, "could not be read", note.CheckUnknown},
		{"no attributed resources", func(a *fakeClaimAccounts) { a.att["111"] = accountAttribution() }, nil, noEvidence, note.CheckUnobserved},
		{"no current rollup", func(*fakeClaimAccounts) {}, nil, "no current IaC rollup", note.CheckUnknown},
		{"rollup truncated", func(a *fakeClaimAccounts) {
			att := accountAttribution(asset.AttributionGroup{Repo: "acme/infra", Resources: 10})
			att.Truncated = true
			a.att["111"] = att
		}, nil, "too many repos", note.CheckUnknown},
		{"connector not swept recently", func(a *fakeClaimAccounts) {
			att := accountAttribution(asset.AttributionGroup{Repo: "acme/infra", Resources: 10})
			att.NewestSeen = recheckNow.Add(-72 * time.Hour)
			a.att["111"] = att
		}, nil, "not seen", note.CheckUnknown},
		{"no source configured", func(*fakeClaimAccounts) {}, func(w *NoteClaimRecheckWorker) { w.accounts = nil }, "no account evidence source", note.CheckUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, store, accounts := newAccountFixture()
			store.claims = []note.Note{claim}
			tc.setup(accounts)
			if tc.w != nil {
				tc.w(w)
			}
			require.NoError(t, recheck(t, w))
			require.Equal(t, tc.state, store.checks["c1"].State)
			require.Contains(t, store.checks["c1"].Reason, tc.want)
		})
	}
}

// The thresholds are the product's: the recheck must turn at exactly the shares the docs
// state, so a change to a constant fails here, not in a customer's claims.
func TestNoteClaimRecheck_AccountThresholds(t *testing.T) {
	require.InDelta(t, 0.5, note.AccountFreshShare, 0)
	require.InDelta(t, 0.8, note.AccountSuggestShare, 0)
	require.Equal(t, 20, note.AccountSuggestMinResources)

	repoClaim := accountClaimOn("c1", "111", note.RelationDeploysFrom, `{"repo":"acme/infra"}`)
	teamClaim := accountClaimOn("c1", "111", note.RelationAccountableTeam, `{"team":"payments"}`)
	repos := func(declared, other int) asset.AccountAttribution {
		return accountAttribution(asset.AttributionGroup{Repo: "acme/infra", Resources: declared}, asset.AttributionGroup{Repo: "acme/other", Resources: other})
	}
	teams := func(declared, data, net, unread int) asset.AccountAttribution {
		return accountAttribution(
			asset.AttributionGroup{Repo: "a/x", Team: "payments", Resources: declared},
			asset.AttributionGroup{Repo: "a/y", Team: "data", Resources: data},
			asset.AttributionGroup{Repo: "a/w", Team: "net", Resources: net},
			asset.AttributionGroup{Repo: "a/z", Resources: unread},
		)
	}
	cases := []struct {
		name  string
		claim note.Note
		att   asset.AccountAttribution
		want  string
	}{
		{"repo at exactly half and leading", repoClaim, accountAttribution(asset.AttributionGroup{Repo: "acme/infra", Resources: 50}, asset.AttributionGroup{Repo: "acme/a", Resources: 30}, asset.AttributionGroup{Repo: "acme/b", Resources: 20}), note.CheckFresh},
		{"repo one resource under half", repoClaim, accountAttribution(asset.AttributionGroup{Repo: "acme/infra", Resources: 49}, asset.AttributionGroup{Repo: "acme/a", Resources: 30}, asset.AttributionGroup{Repo: "acme/b", Resources: 21}), note.CheckContradicted},
		{"repo at half but tied with another", repoClaim, repos(50, 50), note.CheckContradicted},
		{"repo at 99%", repoClaim, repos(99, 1), note.CheckFresh},
		{"team at exactly half of the readable and leading", teamClaim, teams(50, 30, 20, 0), note.CheckFresh},
		{"team one resource under half of the readable", teamClaim, teams(49, 30, 21, 0), note.CheckContradicted},
		{"team at half but tied with another", teamClaim, teams(50, 50, 0, 0), note.CheckContradicted},
		{"teams readable for exactly half the account", teamClaim, teams(40, 10, 0, 50), note.CheckFresh},
		{"teams readable for just under half the account", teamClaim, teams(40, 9, 0, 51), note.CheckUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, store, accounts := newAccountFixture()
			store.claims = []note.Note{tc.claim}
			accounts.att["111"] = tc.att
			require.NoError(t, recheck(t, w))
			require.Equal(t, tc.want, store.checks["c1"].State, store.checks["c1"].Reason)
		})
	}
}

func TestAccountClaimUnobservedPathNeedsCompleteEvidence(t *testing.T) {
	c := accountClaimOn("c", "111", note.RelationDeploysFrom, `{"repo":"example/infra","path":"db/main.tf"}`)
	att := accountAttribution(asset.AttributionGroup{Repo: "example/infra", Resources: 10})
	require.Equal(t, note.CheckUnobserved, judgeAccountClaim(c, att, recheckNow).State)
	att.Truncated = true
	require.Equal(t, note.CheckUnknown, judgeAccountClaim(c, att, recheckNow).State)
	att.Truncated = false
	att.Groups = append(att.Groups, asset.AttributionGroup{Repo: "example/other", Resources: 1})
	require.Equal(t, note.CheckUnknown, judgeAccountClaim(c, att, recheckNow).State)
}
