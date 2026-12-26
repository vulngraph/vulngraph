package enrichwork

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Routine work must leave part of every shard to fresh changes, or a
// re-enrichment backlog refuses the admission of a finding that just changed.
func TestShardLimitsReserveCapacityForFreshChanges(t *testing.T) {
	rows, bytes := shardLimits(1)
	require.Equal(t, int32(maxShardRows), rows)
	require.Equal(t, int32(maxShardBytes), bytes)
	for _, priority := range []int{2, 3, 4} {
		rows, bytes := shardLimits(priority)
		require.Less(t, rows, int32(maxShardRows))
		require.Less(t, bytes, int32(maxShardBytes))
		require.GreaterOrEqual(t, rows, int32(PageRows), "routine work must still admit a whole page")
	}
}

// The backlog's age runs from the oldest first admission anywhere, not from
// the newest row or an average: one row waiting an hour is an hour of lag.
func TestBacklogAgeIsTheOldestAdmission(t *testing.T) {
	read := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	b := newBacklog([]ShardBacklog{
		shardBacklog(3, 10, read.Add(-2*time.Minute), read),
		shardBacklog(7, 1, read.Add(-time.Hour), read),
		shardBacklog(9, 400, read.Add(-5*time.Second), read),
	})
	require.Equal(t, int64(411), b.Rows)
	require.Equal(t, time.Hour, b.OldestAge)
	require.Equal(t, 2*time.Minute, b.Shards[0].OldestAge)
	require.Equal(t, time.Hour, b.Shards[1].OldestAge)

	require.Zero(t, shardBacklog(1, 1, read.Add(time.Second), read).OldestAge, "an admission after the read is clamped, never negative")

	empty := newBacklog(nil)
	require.Zero(t, empty.Rows)
	require.Zero(t, empty.OldestAge)
}

// One request naming a finding twice keeps the earlier change, and the run
// that change came from, so a scored line names the run it measured.
// A measured change (cloudtrail, webhook) is kept over a sync's own start
// whenever it came, and the earlier one within a kind: a periodic sync at
// 10:05 must not hide the CloudTrail write a sync measured at 10:10.
func TestPreferChange(t *testing.T) {
	const m = int64(60_000)
	periodic := Input{ChangedAt: 605 * m, RunID: 1, Origin: OriginSync}
	cloudtrail := Input{ChangedAt: 610 * m, RunID: 2, Origin: "cloudtrail"}
	webhook := Input{ChangedAt: 612 * m, RunID: 3, Origin: "webhook"}
	legacy := Input{ChangedAt: 615 * m} // admitted before kinds: a CloudTrail change
	tests := []struct {
		name string
		a, b Input
		want bool
	}{
		{"measured over an earlier sync start", cloudtrail, periodic, true},
		{"a sync start never over a measured change", periodic, cloudtrail, false},
		{"earlier of two measured", cloudtrail, webhook, true},
		{"a later measured change does not replace an earlier one", webhook, cloudtrail, false},
		{"earlier of two sync starts", Input{ChangedAt: 600 * m, Origin: OriginSync}, periodic, true},
		{"a pre-kind origin is measured", legacy, periodic, true},
		{"any change over none", periodic, Input{}, true},
		{"none over nothing", Input{}, Input{}, false},
		{"an equal change keeps the incoming one", cloudtrail, cloudtrail, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, preferChange(tt.a, tt.b))
		})
	}
}

func TestGroupInputsKeepsTheRunOfTheEarlierChange(t *testing.T) {
	groups, err := groupInputs([]Input{
		{ID: "f", ChangedAt: 3000, RunID: 2},
		{ID: "f", ChangedAt: 2000, RunID: 1},
		{ID: "f"},
		{ID: "g", ChangedAt: 4000, RunID: 3},
		{ID: "h", ChangedAt: 1000, RunID: 4, Origin: OriginSync, ConnectorID: "c"},
		{ID: "h", ChangedAt: 5000, RunID: 5, Origin: "cloudtrail", ConnectorID: "c"},
		{ID: "h", ChangedAt: 900, RunID: 6, Origin: OriginSync, ConnectorID: "d"},
	}, 1)
	require.NoError(t, err)
	got := map[string]Input{}
	for _, batch := range groups {
		for _, in := range batch {
			got[in.ID] = in
		}
	}
	require.Equal(t, Input{ID: "f", ChangedAt: 2000, RunID: 1}, got["f"])
	require.Equal(t, Input{ID: "g", ChangedAt: 4000, RunID: 3}, got["g"])
	require.Equal(t, Input{ID: "h", ChangedAt: 5000, RunID: 5, Origin: "cloudtrail", ConnectorID: "c"}, got["h"], "the measured change survives a later, earlier sync start")
	_, err = groupInputs([]Input{{ID: "f", RunID: -1}}, 1)
	require.Error(t, err)
}
