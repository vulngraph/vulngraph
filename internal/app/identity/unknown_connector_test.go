package identity

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCensusUnknownConnectorAccount(t *testing.T) {
	for _, accounts := range []censusAWSAccounts{
		{"unknown": ""},
		{"unknown": "", "known": "111111111111"},
	} {
		c, err := NewService(&fakeRepo{}).WithAWSAccounts(accounts).Census(context.Background())
		require.NoError(t, err)
		require.False(t, c.Roles.RolesKnown)
		require.Contains(t, c.Roles.RolesUnknownReason, "account")
		require.Contains(t, c.Roles.RolesUnknownReason, "connector")
		if len(accounts) == 2 {
			require.Equal(t, []string{"111111111111"}, c.Roles.AccountsUnread)
			require.Contains(t, c.Roles.RolesUnknownReason, "accounts_unread")
		}
	}
}

func TestCensusKnownConnectorWithCompleteRoleListing(t *testing.T) {
	r := role("111111111111", "example", censusNow)
	r.ListedComplete = true
	svc := NewService(&fakeRepo{in: censusInput{Roles: []Role{r}}}).WithAWSAccounts(censusAWSAccounts{"known": "111111111111"})
	svc.now = func() time.Time { return censusNow }
	c, err := svc.Census(context.Background())
	require.NoError(t, err)
	require.True(t, c.Roles.RolesKnown)
	require.Empty(t, c.Roles.RolesUnknownReason)
}
