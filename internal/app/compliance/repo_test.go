package compliance

import (
	"strings"
	"testing"
)

// TestInventorySamplesDropsUnseenRows pins the sweep condition of the sample
// read: a row is kept unless its latest prov_connector_id names a swept
// connector and its last_seen is before that connector's cutoff. The
// ClickHouse half is TestCHInventory_SamplesNameMembersAndDropUnseenRows.
func TestInventorySamplesDropsUnseenRows(t *testing.T) {
	for name, pin := range map[string]string{
		"the row's connector is looked up among the sweeps": "(indexOf(CAST(? AS Array(String)), JSONExtractString(metadata, 'prov_connector_id')) AS sweep) = 0",
		"a swept connector's row is kept only when seen":    "OR (toUnixTimestamp(last_seen) >= CAST(? AS Array(Int64))[sweep] AS seen)",
		"a row in a region its sync leaves out is kept":     "OR (has(CAST(? AS Array(Array(String)))[sweep], region)",
		"only when its region's scope read it":              "AND JSONExtractString(metadata, 'prov_read_scope') = 'region'))",
		"such a row's sample is marked unread":              "toUInt8(sweep != 0 AND NOT seen) AS unread,",
		"an unread shape is its own sample":                 "GROUP BY provider, type, evidence, unread",
		"each sample counts and names its members":          "count() AS members,",
	} {
		if !strings.Contains(inventorySamples, pin) {
			t.Errorf("%s: missing %q", name, pin)
		}
	}
}
