package note

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type fakeAccounts struct {
	accounts map[string]string
	err      error
	calls    int
}

func (f *fakeAccounts) AccountsByIDs(_ context.Context, ids []string) (map[string]string, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]string{}
	for _, id := range ids {
		if a, ok := f.accounts[id]; ok {
			out[id] = a
		}
	}
	return out, nil
}

func declare(t *testing.T, svc *Service, relation, kind, id, value string, audience ...string) {
	t.Helper()
	req := claimReq(relation, kind, id, value)
	req.Audience = audience
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u", Email: "a@b.example", Role: auth.RoleAdmin})
	_, err := svc.Add(ctx, req)
	require.NoError(t, err)
}

func TestSearchKnowledge_ScopedAssetClaimsNeedTheirAccount(t *testing.T) {
	repo := newFakeRepo()
	accounts := &fakeAccounts{accounts: map[string]string{"a-in": "111", "a-out": "222"}}
	svc, _ := clockedService(repo)
	svc.WithAssetAccounts(accounts)
	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-in", `{"repo":"acme/in"}`, "111")
	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-out", `{"repo":"acme/out"}`, "111")
	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-gone", `{"repo":"acme/gone"}`, "111")
	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-hidden", `{"repo":"acme/hidden"}`, "999")

	k, err := svc.SearchKnowledge(scopedCtx(t, "111"), Search{})
	require.NoError(t, err)
	require.Len(t, k.Claims, 1, "an asset outside the accounts, one with no row, and one outside the audience are not visible")
	require.Equal(t, "a-in", k.Claims[0].Subject.ID)

	k, err = svc.SearchKnowledge(context.Background(), Search{})
	require.NoError(t, err)
	require.Len(t, k.Claims, 4, "an unscoped caller sees every claim")
}

func TestSearchKnowledge_OutOfAudienceClaimsCostNoLookup(t *testing.T) {
	repo := newFakeRepo()
	accounts := &fakeAccounts{err: errors.New("ch down")}
	svc, _ := clockedService(repo)
	svc.WithAssetAccounts(accounts)
	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/x"}`, "999")

	k, err := svc.SearchKnowledge(scopedCtx(t, "111"), Search{})
	require.NoError(t, err, "a failing account lookup cannot hint at a claim the caller may not see")
	require.Empty(t, k.Claims)
	require.Zero(t, accounts.calls)

	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-2", `{"repo":"acme/y"}`, "111")
	_, err = svc.SearchKnowledge(scopedCtx(t, "111"), Search{})
	require.ErrorIs(t, err, accounts.err, "a claim the caller may see that cannot be placed is an error, not an empty list")
}

func TestSearchKnowledge_NoAccountSourceHidesAssetClaimsFromAScopedCaller(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	declare(t, svc, RelationDeploysFrom, SubjectAsset, "a-1", `{"repo":"acme/x"}`, "111")
	declare(t, svc, RelationGroundRule, SubjectEstate, "estate", `{"text":"r"}`, "111")
	k, err := svc.SearchKnowledge(scopedCtx(t, "111"), Search{})
	require.NoError(t, err)
	require.Len(t, k.Claims, 1)
	require.Equal(t, SubjectEstate, k.Claims[0].Subject.Kind)
}

func TestSearchKnowledge_Validation(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	for name, q := range map[string]Search{
		"unknown relation":   {Relation: "owner"},
		"plain note":         {Relation: RelationNote},
		"finding subject":    {SubjectKind: SubjectFinding},
		"unknown subject":    {SubjectKind: "cluster"},
		"nul in subject id":  {SubjectID: "a\x00b"},
		"text with nul byte": {Text: "a\x00b"},
	} {
		_, err := svc.SearchKnowledge(context.Background(), q)
		require.Error(t, err, name)
	}
	repo.searchErr = errors.New("pg down")
	_, err := svc.SearchKnowledge(context.Background(), Search{})
	require.ErrorIs(t, err, repo.searchErr)
	_, err = svc.GroundRules(context.Background())
	require.ErrorIs(t, err, repo.searchErr)
}

func TestGroundRules_OnlyTheFourRelationsOnEstateAndAccounts(t *testing.T) {
	svc, _ := clockedService(newFakeRepo())
	declare(t, svc, RelationGroundRule, SubjectEstate, "estate", `{"text":"r"}`, "*")
	declare(t, svc, RelationRunbook, SubjectAccount, "111", `{"url":"https://x.example/a"}`, "*")
	declare(t, svc, RelationTracker, SubjectAsset, "a-1", `{"system":"linear","key":"K"}`, "*")
	declare(t, svc, RelationAccountableTeam, SubjectAccount, "111", `{"team":"t"}`, "*")
	k, err := svc.GroundRules(context.Background())
	require.NoError(t, err)
	var got []string
	for _, c := range k.Claims {
		got = append(got, c.Relation+"@"+c.Subject.Kind)
	}
	require.Equal(t, []string{"ground_rule@estate", "runbook@account"}, got)
}

func TestDeclaredFix(t *testing.T) {
	repo := newFakeRepo()
	svc, _ := clockedService(repo)
	declare(t, svc, RelationAccountableTeam, SubjectAccount, "111", `{"team":"account-team"}`, "111")
	declare(t, svc, RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"asset-team"}`, "111")
	declare(t, svc, RelationDeploysFrom, SubjectAccount, "111", `{"repo":"acme/account"}`, "222")
	declare(t, svc, RelationModuleSource, SubjectAsset, "a-1", `{"repo":"acme/modules"}`, "111")

	t.Run("unscoped caller: the asset's own claim, and the account's repo", func(t *testing.T) {
		d, err := svc.DeclaredFix(context.Background(), "a-1", "111")
		require.NoError(t, err)
		require.JSONEq(t, `{"team":"asset-team"}`, string(d.Team.Value))
		require.JSONEq(t, `{"repo":"acme/account"}`, string(d.Repo.Value), "module_source is not the deploys_from")
	})
	t.Run("scoped caller: only claims whose audience includes it", func(t *testing.T) {
		d, err := svc.DeclaredFix(scopedCtx(t, "111"), "a-1", "111")
		require.NoError(t, err)
		require.JSONEq(t, `{"team":"asset-team"}`, string(d.Team.Value))
		require.Nil(t, d.Repo, "the account's repo claim has another audience")
	})
	t.Run("the better use wins within one subject, whatever its age", func(t *testing.T) {
		current := firstClaimID(t, repo, RelationAccountableTeam, SubjectAsset)
		repo.checks[current] = AnchorCheck{NoteID: current, State: CheckFresh, CheckedAt: testNow}
		declare(t, svc, RelationAccountableTeam, SubjectAsset, "a-1", `{"team":"newer-unchecked"}`, "111")
		d, err := svc.DeclaredFix(context.Background(), "a-1", "111")
		require.NoError(t, err)
		require.JSONEq(t, `{"team":"asset-team"}`, string(d.Team.Value))
		require.Equal(t, UseAnswer, d.Team.Use)
	})
	t.Run("a failed read is an error", func(t *testing.T) {
		repo.claimsErr = errors.New("pg down")
		_, err := svc.DeclaredFix(context.Background(), "a-1", "111")
		require.ErrorIs(t, err, repo.claimsErr)
	})
}

func firstClaimID(t *testing.T, repo *fakeRepo, relation, kind string) string {
	t.Helper()
	for id, n := range repo.rows {
		if n.Relation == relation && n.SubjectKind == kind {
			return id
		}
	}
	require.FailNow(t, "no such claim")
	return ""
}
