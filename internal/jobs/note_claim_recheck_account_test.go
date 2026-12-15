package jobs

import (
	"context"
	"encoding/json"
	"errors"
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
	return f.att[account], nil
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
	}{
		{"read error", func(a *fakeClaimAccounts) { a.err = errors.New("clickhouse down") }, nil, "could not be read"},
		{"no attributed resources", func(a *fakeClaimAccounts) { a.att["111"] = accountAttribution() }, nil, "no IaC-attributed"},
		{"connector not swept recently", func(a *fakeClaimAccounts) {
			att := accountAttribution(asset.AttributionGroup{Repo: "acme/infra", Resources: 10})
			att.NewestSeen = recheckNow.Add(-72 * time.Hour)
			a.att["111"] = att
		}, nil, "not seen"},
		{"no source configured", func(*fakeClaimAccounts) {}, func(w *NoteClaimRecheckWorker) { w.accounts = nil }, "no account evidence source"},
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
			require.Equal(t, note.CheckUnknown, store.checks["c1"].State)
			require.Contains(t, store.checks["c1"].Reason, tc.want)
		})
	}
}
