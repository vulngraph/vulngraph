package compliance

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

// A SOC2 CC6.3 control covers every technique of its cloud's CIEM catalog: a
// rule the control leaves out has findings that never count toward it, so the
// control under-reports its failing resources.
func TestSOC2LeastPrivilegeControlsCoverTheCIEMCatalog(t *testing.T) {
	for id, rules := range map[string][]ciem.PrivescRule{
		"SOC2-CC6.3-AWS": ciem.AWSPrivescRules(),
		"SOC2-CC6.3-GCP": ciem.GCPPrivescRules(),
	} {
		var mapped []string
		for _, c := range controls {
			if c.ID == id {
				mapped = c.CheckIDs
			}
		}
		require.NotEmpty(t, rules, id)
		require.Len(t, mapped, len(rules), "%s maps exactly the catalog", id)
		for _, r := range rules {
			require.Contains(t, mapped, r.ID, "%s leaves out CIEM rule %s", id, r.ID)
		}
	}
	require.Contains(t, awsPrivescCheckIDs, "aws-privesc-30")
}
