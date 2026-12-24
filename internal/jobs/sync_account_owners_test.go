package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

type fakeAWSAccounts struct {
	accounts []string
	err      error
}

func (f fakeAWSAccounts) AWSAccountIDs(context.Context) ([]string, error) { return f.accounts, f.err }

type fakeOrgStore struct {
	byType map[string][]asset.Asset
	err    error
}

func (f fakeOrgStore) ListByType(_ context.Context, t string, _ int) ([]asset.Asset, error) {
	return f.byType[t], f.err
}

const (
	ownAcct     = "111111111111"
	siblingAcct = "222222222222"
	memberAcct  = "333333333333"
	vendorAcct  = "999999999999"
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

func orgAssets(mgmt string, members ...string) []asset.Asset {
	out := []asset.Asset{{ID: "aws_org:o-1", Type: orgPostureType, Provider: asset.ProviderAWS, AccountID: mgmt}}
	for _, m := range members {
		out = append(out, asset.Asset{ID: "aws_org_account:" + m, Type: orgAccountPostureType, Provider: asset.ProviderAWS, AccountID: m})
	}
	return out
}

func TestStampTrustedAccountOwnership(t *testing.T) {
	tests := []struct {
		name          string
		conns         fakeAWSAccounts
		stored        orgAccountStore
		sweep         []asset.Asset
		role          asset.Asset
		wantStamped   bool
		wantKnown     string
		wantOwnership string
	}{
		{name: "connector account is known; no org read", conns: fakeAWSAccounts{accounts: []string{ownAcct, siblingAcct}},
			role: trustingRole(siblingAcct, vendorAcct), wantStamped: true, wantKnown: siblingAcct, wantOwnership: checks.AccountOwnershipConnectors},
		{name: "stored org members are known", conns: fakeAWSAccounts{accounts: []string{ownAcct}},
			stored: fakeOrgStore{byType: map[string][]asset.Asset{orgPostureType: orgAssets(siblingAcct)[:1], orgAccountPostureType: orgAssets(siblingAcct, memberAcct)[1:]}},
			role:   trustingRole(memberAcct, siblingAcct, vendorAcct), wantStamped: true, wantKnown: siblingAcct + "," + memberAcct, wantOwnership: checks.AccountOwnershipOrganization},
		{name: "this sweep's org read counts", conns: fakeAWSAccounts{accounts: []string{ownAcct}}, sweep: orgAssets(ownAcct, memberAcct),
			role: trustingRole(memberAcct), wantStamped: true, wantKnown: memberAcct, wantOwnership: checks.AccountOwnershipOrganization},
		{name: "stored org read failing leaves connectors only", conns: fakeAWSAccounts{accounts: []string{ownAcct}},
			stored: fakeOrgStore{err: errors.New("ch down")}, role: trustingRole(memberAcct),
			wantStamped: true, wantKnown: "", wantOwnership: checks.AccountOwnershipConnectors},
		{name: "members without their organization are not a complete list", conns: fakeAWSAccounts{accounts: []string{ownAcct}},
			stored: fakeOrgStore{byType: map[string][]asset.Asset{orgAccountPostureType: orgAssets(siblingAcct, memberAcct)[1:]}},
			role:   trustingRole(memberAcct, vendorAcct), wantStamped: true, wantKnown: memberAcct, wantOwnership: checks.AccountOwnershipConnectors},
		{name: "connector accounts unread stamps nothing", conns: fakeAWSAccounts{err: errors.New("pg down")},
			role: trustingRole(siblingAcct), wantStamped: false},
		{name: "a role trusting only its own account is left alone", conns: fakeAWSAccounts{accounts: []string{ownAcct}},
			role: trustingRole(ownAcct), wantStamped: false},
		{name: "a role with no trust policy is left alone", conns: fakeAWSAccounts{accounts: []string{ownAcct}},
			role: asset.Asset{ID: "r", Type: "iam_role", Provider: asset.ProviderAWS, AccountID: ownAcct, Metadata: map[string]string{}}, wantStamped: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := tc.role.Metadata
			assets := append([]asset.Asset{tc.role}, tc.sweep...)
			stampTrustedAccountOwnership(context.Background(), tc.conns, tc.stored, assets)
			got := assets[0].Metadata
			_, stamped := got[checks.MetaAccountOwnership]
			require.Equal(t, tc.wantStamped, stamped)
			_, mutated := before[checks.MetaAccountOwnership]
			require.False(t, mutated, "the collector's metadata map is copied, not written through")
			if tc.wantStamped {
				require.Equal(t, tc.wantKnown, got[checks.MetaTrustedAccountsKnown])
				require.Equal(t, tc.wantOwnership, got[checks.MetaAccountOwnership])
			}
		})
	}
}

// The stamp and the check agree end to end: a role trusting only sibling
// accounts does not fire; one also trusting a vendor fires on the vendor alone.
func TestStampTrustedAccountOwnership_FeedsTheCheck(t *testing.T) {
	c, ok := checks.Default().ByID("aws-iam-role-cross-account-no-external-id")
	require.True(t, ok)
	role := func(trusted ...string) asset.Asset {
		a := trustingRole(trusted...)
		doc, err := json.Marshal(a.Metadata["trust_policy"])
		require.NoError(t, err)
		a.Metadata["policies"] = `[{"name":"t","type":"trust","managed":false,"document":` + string(doc) + `}]`
		return a
	}
	conns := fakeAWSAccounts{accounts: []string{ownAcct, siblingAcct}}
	sweep := []asset.Asset{role(siblingAcct), role(siblingAcct, vendorAcct)}
	stampTrustedAccountOwnership(context.Background(), conns, nil, sweep)
	require.False(t, c.Violates(sweep[0]))
	require.True(t, c.Violates(sweep[1]))
	require.Equal(t, "arn:aws:iam::"+vendorAcct+":role/x", c.EvidenceFor(sweep[1])["trusted_principals"])
}
