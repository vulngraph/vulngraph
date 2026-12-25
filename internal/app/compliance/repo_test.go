package compliance

import (
	"strings"
	"testing"
)

// TestInventorySamplesDropsUnseenRows pins the sweep condition of the sample
// read: a row is kept unless its latest prov_connector_id names a swept
// connector and its last_seen is before that connector's cutoff, and how a
// row in an unread region is kept and marked. The ClickHouse halves are
// TestCHInventory_SamplesNameMembersAndDropUnseenRows and
// TestCHInventory_UnreadRegionRowsAreUnreadSamples.
func TestInventorySamplesDropsUnseenRows(t *testing.T) {
	for name, pin := range map[string]string{
		"the row's connector is looked up among the sweeps": "(indexOf(CAST(? AS Array(String)), JSONExtractString(metadata, 'prov_connector_id')) AS sweep) = 0",
		"a swept connector's row is kept only when seen":    "OR (toUnixTimestamp(last_seen) >= CAST(? AS Array(Int64))[sweep] AS seen)",
		// One branch: a row in a left-out region is kept only when its
		// region's scope read it, never because the region was left out alone
		// (a globally listed bucket deleted there would linger for the TTL).
		"a row in a region its sync leaves out is kept only when its region's scope read it": "OR (has(CAST(? AS Array(Array(String)))[sweep], region)\n\t\t\t\t\t\t\tAND JSONExtractString(metadata, 'prov_read_scope') = 'region'))",
		"a kept unseen row is unseen":                        "sweep != 0 AND NOT seen AS unseen,",
		"an unseen or admin-excluded row's sample is unread": "toUInt8(unseen OR has(CAST(? AS Array(Array(String)))[indexOf(CAST(? AS Array(String)), connector_id)], region)) AS unread,",
		"an unread shape is its own sample, per region":      "GROUP BY provider, type, evidence, unread, unread_region",
		"each sample counts and names its members":           "count() AS members,",
	} {
		if !strings.Contains(inventorySamples, pin) {
			t.Errorf("%s: missing %q", name, pin)
		}
	}
}
