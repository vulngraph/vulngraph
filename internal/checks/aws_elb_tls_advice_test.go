package checks

import (
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

var elbv2PolicyName = regexp.MustCompile(`ELBSecurityPolicy-TLS13-[A-Za-z0-9-]*[0-9]`)

// Following one ELBv2 TLS check's advice must not trip another: every policy
// the PQC, FIPS and weak-policy remediations name is on the recommended
// restricted-cipher list, and offers what its own check asks for. A FIPS-PQ
// policy without Res is not on that list.
func TestELBv2TLSAdviceSatisfiesEveryTLSCheck(t *testing.T) {
	for _, tc := range []struct {
		check Check
		meets func(string) (bool, bool)
	}{
		{awsELBv2ListenerNoPQC, elbv2PQCPolicy},
		{awsELBv2ListenerNoFIPS, elbv2FIPSPolicy},
		{awsELBWeakTLSPolicy, nil},
	} {
		t.Run(tc.check.ID, func(t *testing.T) {
			names := elbv2PolicyName.FindAllString(tc.check.Remediation, -1)
			require.NotEmpty(t, names)
			for _, name := range names {
				require.True(t, slices.Contains(recommendedELBv2TLSPolicies, name),
					"%s advises %s, which aws-elb-weak-tls-policy flags", tc.check.ID, name)
				pq, known := elbv2PQCPolicy(name)
				require.True(t, known && pq, "%s advises %s, which aws-elbv2-listener-no-pqc-tls flags", tc.check.ID, name)
				if tc.meets != nil {
					ok, known := tc.meets(name)
					require.True(t, known && ok, "%s advises %s, which does not meet the check itself", tc.check.ID, name)
				}
			}
		})
	}
}
