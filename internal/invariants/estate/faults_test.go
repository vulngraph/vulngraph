package estate

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScriptBudgetFaultRecordsProgress(t *testing.T) {
	for _, tc := range []struct {
		class FaultClass
		read  []string
	}{
		{FaultThrottle, []string{"global services", Region}},
		{FaultDeadline, []string{"global services"}},
	} {
		t.Run(string(tc.class), func(t *testing.T) {
			s := &Script{}
			s.Fail(AccountB, Fault{Class: tc.class, Family: "rds:databases"})
			c := &AWS{Sweeps: &Sweeps{}, Script: s}
			res, err := c.Collect(context.Background(), map[string]string{"role_arn": "arn:aws:iam::" + AccountB + ":role/acme"})
			require.NoError(t, err)
			require.True(t, res.Partial)
			require.True(t, res.BudgetOnly)
			require.Equal(t, tc.read, res.ReadScopes)
			if tc.class == FaultDeadline {
				require.Equal(t, []string{Region}, res.UnreadScopes)
				require.Empty(t, res.CompletedEnumerations)
			} else {
				var scopes []string
				for _, claim := range res.CompletedEnumerations {
					scopes = append(scopes, claim.Scope)
				}
				require.NotContains(t, scopes, Region+"/rds:databases")
				require.Contains(t, scopes, Region+"/ec2:instances")
			}
		})
	}
}
