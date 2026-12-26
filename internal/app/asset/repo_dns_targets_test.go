package asset

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestDNSTargetHolders_MatchSelectsIDsNotVersions pins the shape that makes a
// released address readable: the value match lives only in the id key select,
// so the argMax aggregation reads every version of a matched resource. With
// the match in the aggregation's own WHERE, a newer version that no longer
// carries the address is filtered out and argMax returns the released address
// as the current one.
func TestDNSTargetHolders_MatchSelectsIDsNotVersions(t *testing.T) {
	q := dnsTargetHolders
	keySelect := strings.Index(q, "id IN (\n\t\t\t\tSELECT id FROM assets")
	require.Positive(t, keySelect, "the value match picks ids in a key select")
	aggregate := strings.Index(q, "argMax(public_ip, synced_at)")
	require.Positive(t, aggregate)
	require.Less(t, aggregate, keySelect, "the aggregation reads the rows the key select's ids name")
	for _, match := range []string{"hasAny(", "trim(TRAILING", "has(CAST(? AS Array(String)), id)"} {
		at := strings.Index(q, match)
		require.Greaterf(t, at, keySelect, "%s filters versions: it must sit inside the key select", match)
		require.Equalf(t, 1, strings.Count(q, match), "%s appears once, in the key select", match)
	}
	require.Equal(t, 2, strings.Count(q, "type IN (%s)"), "both the key select and the aggregation bind the type list")
	require.Contains(t, q, "groupUniqArrayIf(public_ip, public_ip != '')", "an empty public_ip is no past address")
}
