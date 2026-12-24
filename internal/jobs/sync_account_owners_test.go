package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

type fakeAWSAccounts struct {
	accounts map[string]string
	err      error
}

func (f fakeAWSAccounts) AWSConnectorAccounts(context.Context) (map[string]string, error) {
	return f.accounts, f.err
}

type fakeOrgStore struct {
	byType map[string][]asset.Asset
	err    error
	// full makes every listing come back at the listing limit: truncated.
	full bool
	// errFor and fullFor fail or truncate one type's listing only.
	errFor, fullFor string
}

func (f fakeOrgStore) ListByType(_ context.Context, t string, _ int) ([]asset.Asset, error) {
	if f.full || t == f.fullFor {
		return make([]asset.Asset, asset.TypeListingLimit), nil
	}
	if t == f.errFor {
		return nil, errors.New("ch timeout")
	}
	return f.byType[t], f.err
}

const (
	ownAcct       = "111111111111"
	connectedAcct = "222222222222"
	memberAcct    = "333333333333"
	vendorAcct    = "999999999999"
)

func trustingRole(trusted ...string) asset.Asset {
	trust := `{"Statement":[`
	for i, acct := range trusted {
		if i > 0 {
			trust += ","
		}
		trust += `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:role/x"},"Action":"sts:AssumeRole"}`
	}
	trust += `]}`
	return asset.Asset{ID: "arn:aws:iam::" + ownAcct + ":role/r", Type: "iam_role", Provider: asset.ProviderAWS,
		AccountID: ownAcct, Metadata: map[string]string{"trust_policy": trust}}
}

// orgRows are the collector's posture assets, typed with its own spelling.
func orgRows(seen time.Time, mgmt string, members ...string) (orgs, accounts []asset.Asset) {
	orgs = []asset.Asset{{ID: "aws_org:o-1", Type: "aws_organization", Provider: asset.ProviderAWS, AccountID: mgmt, LastSeen: seen}}
	for _, m := range members {
		accounts = append(accounts, asset.Asset{ID: "aws_org_account:" + m, Type: "aws_org_account", Provider: asset.ProviderAWS, AccountID: m, LastSeen: seen})
	}
	return orgs, accounts
}

func storeOf(orgs, accounts []asset.Asset) fakeOrgStore {
	return fakeOrgStore{byType: map[string][]asset.Asset{"aws_organization": orgs, "aws_org_account": accounts}}
}

func TestStampTrustedAccountOwnership(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	conns := fakeAWSAccounts{accounts: map[string]string{ownAcct: "conn-own", connectedAcct: "conn-b"}}
	fresh, stale := now.Add(-time.Hour), now.Add(-orgListFreshness-time.Hour)
	freshOrg, freshMembers := orgRows(fresh, vendorAcct, memberAcct)
	staleOrg, staleMembers := orgRows(stale, vendorAcct, memberAcct)
	_, staleMember := orgRows(stale, "", memberAcct)
	sweepOrg, sweepMembers := orgRows(now, ownAcct, memberAcct)
	tests := []struct {
		name   string
		conns  fakeAWSAccounts
		stored orgAccountStore
		sweep  []asset.Asset
		role   asset.Asset
		want   *checks.AccountOwnership // nil: nothing stamped
	}{
		{name: "connector accounts are read, not owned; no member list", conns: conns,
			role: trustingRole(connectedAcct, vendorAcct),
			want: &checks.AccountOwnership{Connectors: map[string]string{connectedAcct: "conn-b"}}},
		{name: "stored fresh members are members", conns: conns, stored: storeOf(freshOrg, freshMembers),
			role: trustingRole(memberAcct, connectedAcct, vendorAcct),
			want: &checks.AccountOwnership{MembersRead: true, Members: []string{memberAcct, vendorAcct}, Connectors: map[string]string{connectedAcct: "conn-b"}}},
		{name: "this sweep's organization read counts", conns: conns, sweep: append(sweepOrg, sweepMembers...),
			role: trustingRole(memberAcct),
			want: &checks.AccountOwnership{MembersRead: true, Members: []string{memberAcct}, Connectors: map[string]string{}}},
		{name: "a stale organization is no member list", conns: conns, stored: storeOf(staleOrg, staleMembers),
			role: trustingRole(memberAcct),
			want: &checks.AccountOwnership{Connectors: map[string]string{}}},
		{name: "a member that left the organization is no longer a member", conns: conns, stored: storeOf(freshOrg, staleMember),
			role: trustingRole(memberAcct),
			want: &checks.AccountOwnership{MembersRead: true, Connectors: map[string]string{}}},
		{name: "a failed stored read leaves no member list", conns: conns, stored: fakeOrgStore{err: errors.New("ch down")},
			role: trustingRole(memberAcct),
			want: &checks.AccountOwnership{Connectors: map[string]string{}}},
		{name: "a truncated stored read leaves no member list", conns: conns, stored: fakeOrgStore{full: true},
			role: trustingRole(memberAcct),
			want: &checks.AccountOwnership{Connectors: map[string]string{}}},
		// The organization read succeeded and is fresh, but its member
		// listing did not complete: the members read so far are not the list.
		{name: "a fresh organization whose member read failed is no member list", conns: conns,
			stored: fakeOrgStore{byType: map[string][]asset.Asset{"aws_organization": freshOrg, "aws_org_account": freshMembers}, errFor: "aws_org_account"},
			role:   trustingRole(memberAcct),
			want:   &checks.AccountOwnership{Connectors: map[string]string{}}},
		{name: "a fresh organization whose member read was truncated is no member list", conns: conns,
			stored: fakeOrgStore{byType: map[string][]asset.Asset{"aws_organization": freshOrg}, fullFor: "aws_org_account"},
			role:   trustingRole(memberAcct),
			want:   &checks.AccountOwnership{Connectors: map[string]string{}}},
		{name: "members without their organization are not a complete list", conns: conns, stored: storeOf(nil, freshMembers),
			role: trustingRole(memberAcct),
			want: &checks.AccountOwnership{Members: []string{memberAcct}, Connectors: map[string]string{}}},
		{name: "connector accounts unread stamps nothing", conns: fakeAWSAccounts{err: errors.New("pg down")},
			role: trustingRole(connectedAcct)},
		{name: "a role trusting only its own account is left alone", conns: conns, role: trustingRole(ownAcct)},
		{name: "a role with no trust policy is left alone", conns: conns,
			role: asset.Asset{ID: "r", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: ownAcct, Metadata: map[string]string{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.role.Metadata
			assets := append([]asset.Asset{tc.role}, tc.sweep...)
			stampTrustedAccountOwnership(context.Background(), tc.conns, tc.stored, assets, now)
			raw, stamped := assets[0].Metadata[checks.MetaTrustedAccountOwnership]
			require.Equal(t, tc.want != nil, stamped)
			_, mutated := before[checks.MetaTrustedAccountOwnership]
			require.False(t, mutated, "the collector's metadata map is copied, not written through")
			if tc.want == nil {
				return
			}
			var got checks.AccountOwnership
			require.NoError(t, json.Unmarshal([]byte(raw), &got))
			require.Equal(t, tc.want.MembersRead, got.MembersRead)
			require.ElementsMatch(t, tc.want.Members, got.Members)
			require.Equal(t, len(tc.want.Connectors), len(got.Connectors))
			for k, v := range tc.want.Connectors {
				require.Equal(t, v, got.Connectors[k])
			}
		})
	}
}

// The stamp and the check agree end to end: a member is exempt, an account
// only a connector reads fires low, a vendor fires medium.
func TestStampTrustedAccountOwnership_FeedsTheCheck(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	c, ok := checks.Default().ByID("aws-iam-role-cross-account-no-external-id")
	require.True(t, ok)
	role := func(trusted ...string) asset.Asset {
		a := trustingRole(trusted...)
		doc, err := json.Marshal(a.Metadata["trust_policy"])
		require.NoError(t, err)
		a.Metadata["policies"] = `[{"name":"t","type":"trust","managed":false,"document":` + string(doc) + `}]`
		return a
	}
	orgs, members := orgRows(now.Add(-time.Hour), ownAcct, memberAcct)
	conns := fakeAWSAccounts{accounts: map[string]string{ownAcct: "conn-own", connectedAcct: "conn-b"}}
	sweep := []asset.Asset{role(memberAcct), role(connectedAcct), role(vendorAcct)}
	stampTrustedAccountOwnership(context.Background(), conns, storeOf(orgs, members), sweep, now)
	require.False(t, c.Violates(sweep[0]), "an organization member is exempt")
	require.True(t, c.Violates(sweep[1]))
	require.Equal(t, "low", string(c.SeverityFor(sweep[1])), "a connector-read account is not known to be operated")
	require.Contains(t, c.EvidenceFor(sweep[1])["account_ownership"], "trusts an account Vulngraph reads (account "+connectedAcct+", connector conn-b)")
	require.True(t, c.Violates(sweep[2]))
	require.Equal(t, "medium", string(c.SeverityFor(sweep[2])))
	require.Contains(t, c.EvidenceFor(sweep[2])["account_ownership"], "not members of any organization whose member list was read",
		"the stored organization (the collector's aws_organization) made the member list read")
}
