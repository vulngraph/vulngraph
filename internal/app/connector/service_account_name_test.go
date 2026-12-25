package connector

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// An AWS connector's account goes by the connector's name; an org child's by
// the name Organizations lists, never by the id-derived child name.
func TestAccountName(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := context.Background()
	repo.orgAccounts = map[string]map[string]OrgAccount{
		"org-1": {
			"111111111111": {OrgConnectorID: "org-1", AccountID: "111111111111", Name: "payments-prod"},
			"222222222222": {OrgConnectorID: "org-1", AccountID: "222222222222"},
		},
	}

	for _, tc := range []struct {
		name string
		c    Connector
		want string
	}{
		{"standalone aws", Connector{Type: TypeAWS, Name: "staging"}, "staging"},
		{"org child", Connector{Type: TypeAWS, Name: "org-111111111111",
			Config: map[string]string{ChildKeyOrgConnectorID: "org-1", "aws_account_id": "111111111111"}}, "payments-prod"},
		{"org child Organizations names nothing", Connector{Type: TypeAWS, Name: "org-222222222222",
			Config: map[string]string{ChildKeyOrgConnectorID: "org-1", "aws_account_id": "222222222222"}}, ""},
		{"org child not yet discovered", Connector{Type: TypeAWS, Name: "org-333333333333",
			Config: map[string]string{ChildKeyOrgConnectorID: "org-1", "aws_account_id": "333333333333"}}, ""},
		{"not aws", Connector{Type: TypeGitHub, Name: "acme"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := svc.AccountName(ctx, tc.c)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	require.Zero(t, repo.orgListCalls, "a child sync reads its one account, never the org's whole list")
}
