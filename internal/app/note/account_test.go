package note

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func grp(repo, team string, n int) asset.AttributionGroup {
	return asset.AttributionGroup{Repo: repo, Team: team, Resources: n}
}

func acct(groups ...asset.AttributionGroup) asset.AccountAttribution {
	return asset.AccountAttribution{Account: "111", NewestSeen: testNow.Add(-time.Hour), Groups: groups}
}

func accountClaim(relation, value string) Note {
	return Note{SubjectKind: SubjectAccount, SubjectID: "111", Relation: relation, Value: json.RawMessage(value)}
}

func TestCheckAccountClaim_Repo(t *testing.T) {
	deploys := accountClaim(RelationDeploysFrom, `{"repo":"Acme/Infra"}`)
	withPath := accountClaim(RelationModuleSource, `{"repo":"acme/infra","path":"stacks/db"}`)
	pathGroup := func(repo, path string, n int) asset.AttributionGroup {
		return asset.AttributionGroup{Repo: repo, Path: path, Resources: n}
	}
	cases := []struct {
		name   string
		claim  Note
		att    asset.AccountAttribution
		state  string
		reason string
	}{
		{"leads with most of the account", deploys, acct(grp("acme/infra", "", 80), grp("acme/other", "", 20)), CheckFresh, "holds 80%"},
		{"exactly the fresh share and leading", deploys, acct(grp("acme/infra", "", 50), grp("acme/a", "", 30), grp("acme/b", "", 20)), CheckFresh, "holds 50%"},
		{"just under the fresh share", deploys, acct(grp("acme/infra", "", 49), grp("acme/a", "", 30), grp("acme/b", "", 21)), CheckContradicted, "only 49%"},
		{"repo spelled with host and suffix", deploys, acct(grp("github.com/acme/infra.git", "", 9), grp("acme/x", "", 1)), CheckFresh, "holds 90%"},
		{"another repo leads past the bar", deploys, acct(grp("acme/other", "", 70), grp("acme/infra", "", 30)), CheckContradicted, "acme/other holds 70%"},
		{"between the thresholds with no other majority", deploys, acct(grp("acme/infra", "", 30), grp("acme/a", "", 40), grp("acme/b", "", 30)), CheckContradicted, "the declared repo deploys only 30% of this account"},
		{"below the contradicted share", deploys, acct(grp("acme/infra", "", 10), grp("acme/a", "", 45), grp("acme/b", "", 45)), CheckContradicted, "only 10%"},
		{"declared repo absent", deploys, acct(grp("acme/a", "", 10)), CheckContradicted, "only 0%"},
		{"tie at half is not a lead", deploys, acct(grp("acme/infra", "", 50), grp("acme/other", "", 50)), CheckContradicted, "acme/other holds 50%"},
		{"no attributed resources", deploys, acct(), CheckUnknown, "no IaC-attributed"},
		{"path under the declared path", withPath, acct(pathGroup("acme/infra", "stacks/db/main.tf", 8), pathGroup("acme/infra", "stacks/net/main.tf", 2)), CheckFresh, "holds 80%"},
		{"path elsewhere in the declared repo", withPath, acct(pathGroup("acme/infra", "stacks/net/main.tf", 8), pathGroup("acme/x", "x.tf", 2)), CheckContradicted, "only 0%"},
		{"declared repo observed without paths", withPath, acct(grp("acme/infra", "", 9), grp("acme/x", "", 1)), CheckUnknown, "not its path"},
		{"account not seen recently", deploys, asset.AccountAttribution{NewestSeen: testNow.Add(-49 * time.Hour), Groups: []asset.AttributionGroup{grp("acme/infra", "", 10)}}, CheckUnknown, "not seen"},
		{"account never seen", deploys, asset.AccountAttribution{Groups: []asset.AttributionGroup{grp("acme/infra", "", 10)}}, CheckUnknown, "not seen"},
		{"too many groups to compare", deploys, asset.AccountAttribution{NewestSeen: testNow, Truncated: true, Groups: []asset.AttributionGroup{grp("acme/infra", "", 10)}}, CheckUnknown, "too many repos"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckAccountClaim(tc.claim, tc.att, testNow)
			require.Equal(t, tc.state, got.State, got.Reason)
			require.Contains(t, got.Reason, tc.reason)
		})
	}
}

func TestCheckAccountClaim_Teams(t *testing.T) {
	team := accountClaim(RelationAccountableTeam, `{"team":"@Acme/Payments"}`)
	reviewers := accountClaim(RelationReviewers, `{"teams":["payments","security"]}`)
	cases := []struct {
		name   string
		claim  Note
		att    asset.AccountAttribution
		state  string
		reason string
	}{
		{"team leads", team, acct(grp("a/x", "payments", 7), grp("a/y", "platform", 3)), CheckFresh, "holds 70%"},
		{"another team leads past the bar", team, acct(grp("a/x", "payments", 3), grp("a/y", "platform", 7)), CheckContradicted, "platform holds 70%"},
		{"between the thresholds", team, acct(grp("a/x", "payments", 3), grp("a/y", "platform", 4), grp("a/z", "data", 3)), CheckContradicted, "the declared team owns only 30% of this account"},
		{"a minority with no readable team does not count against the team", team, acct(grp("a/x", "payments", 60), grp("a/y", "", 20), grp("a/z", "data", 20)), CheckFresh, "holds 75%"},
		{"readable teams are under half of the account", team, acct(grp("a/x", "payments", 100), grp("a/y", "", 900)), CheckUnknown, "only 10%"},
		{"readable teams are exactly half of the account", team, acct(grp("a/x", "payments", 500), grp("a/y", "", 500)), CheckFresh, "holds 100%"},
		{"readable teams are just under half", team, acct(grp("a/x", "payments", 499), grp("a/y", "", 501)), CheckUnknown, "only 49%"},
		{"no team could be read", team, acct(grp("a/x", "", 10)), CheckUnknown, "no CODEOWNERS team"},
		{"no resources", team, acct(), CheckUnknown, "no CODEOWNERS team"},
		{"reviewers combined share leads", reviewers, acct(grp("a/x", "payments", 3), grp("a/y", "security", 3), grp("a/z", "platform", 4)), CheckFresh, "teams holds 60%"},
		{"reviewers neither declared team present", reviewers, acct(grp("a/z", "platform", 10)), CheckContradicted, "platform holds 100%"},
		{"team account not seen recently", team, asset.AccountAttribution{NewestSeen: testNow.Add(-72 * time.Hour), Groups: []asset.AttributionGroup{grp("a/x", "payments", 10)}}, CheckUnknown, "not seen"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := CheckAccountClaim(tc.claim, tc.att, testNow)
			require.Equal(t, tc.state, got.State, got.Reason)
			require.Contains(t, got.Reason, tc.reason)
		})
	}
}

func TestCheckAccountClaim_UncheckedRelationIsUnknown(t *testing.T) {
	got := CheckAccountClaim(accountClaim(RelationRunbook, `{"url":"https://x.example"}`), acct(grp("a/x", "t", 10)), testNow)
	require.Equal(t, CheckUnknown, got.State)
}

func TestSameRepoAndPathWithin(t *testing.T) {
	require.True(t, SameRepo("github.com/Acme/Infra.git", "acme/infra"))
	require.False(t, SameRepo("acme/infra2", "acme/infra"))
	require.True(t, PathWithin("stacks/db/main.tf", "stacks/db"))
	require.True(t, PathWithin("stacks/db", "stacks/db"))
	require.False(t, PathWithin("stacks/db2/main.tf", "stacks/db"))
}
