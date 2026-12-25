//go:build integration

package respond

import (
	"context"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// A finding the trail logged once per sweep before Decide deduplicated
// repeats (no "evidence" field, the same conclusion every time) is no hotspot:
// consecutive rows on one footing count once. Each change of footing counts,
// whether the evidence or the conclusion moved, and a finding that flaps back
// to a footing it held before counts every change, through a parked decision
// too. A guardrail whose numbers
// alone wiggled is the same footing.
func TestCHRepo_EscalationHotspots_CountTransitionsNotRows(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	suffix := time.Now().Format("150405.000000")
	repeated, changing, wiggling, flapping, viaParked := "hot-repeat-"+suffix, "hot-change-"+suffix, "hot-wiggle-"+suffix, "hot-flap-"+suffix, "hot-parked-"+suffix
	t.Cleanup(func() {
		for _, target := range []string{repeated, changing, wiggling, flapping, viaParked} {
			_ = ch.Exec(ctx, "ALTER TABLE audit_events DELETE WHERE target_id = ?", target)
		}
	})
	ts := time.Now().Truncate(time.Second)
	record := func(target, details string, i int) {
		require.NoError(t, repo.Record(ctx, AuditEvent{
			ID: target + "-" + string(rune('a'+i)), TS: ts.Add(time.Duration(i) * time.Second), Actor: "agent", Action: "decision",
			TargetType: "finding", TargetID: target, Details: details,
		}))
	}
	for i := range 5 {
		record(repeated, `{"outcome":"escalated","action_class":"remediate","confidence_band":"low","safety_band":"caution"}`, i)
	}
	record(changing, `{"outcome":"escalated","action_class":"remediate","evidence":"e1"}`, 0)
	record(changing, `{"outcome":"escalated","action_class":"remediate","evidence":"e2"}`, 1)
	record(changing, `{"outcome":"escalated","action_class":"isolate","evidence":"e2"}`, 2)
	record(flapping, `{"outcome":"escalated","action_class":"remediate","evidence":"a"}`, 0)
	record(flapping, `{"outcome":"escalated","action_class":"remediate","evidence":"b"}`, 1)
	record(flapping, `{"outcome":"escalated","action_class":"remediate","evidence":"a"}`, 2)
	// Escalated, parked, escalated, parked, escalated on one evidence: every
	// escalation follows a change of footing.
	for i := range 5 {
		outcome := "escalated"
		if i%2 == 1 {
			outcome = "parked_for_approval"
		}
		record(viaParked, `{"outcome":"`+outcome+`","action_class":"remediate","evidence":"a"}`, i)
	}
	for i := range 3 {
		record(wiggling, `{"outcome":"escalated","evidence":"e","cove_concerns":["blast radius `+string(rune('5'+i))+`2.5 above 10"]}`, i)
	}

	// The query itself, past the panel's cap, so other tests' rows cannot
	// crowd these out.
	counts := map[string]int{}
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var target string
			var n uint64
			var latest time.Time
			if err := rows.Scan(&target, &n, &latest); err != nil {
				return err
			}
			counts[target] = int(n)
		}
		return rows.Err()
	}, selectEscalationHotspots, hotspotWindowDays, hotspotWindowDays, 10000))
	require.NotContains(t, counts, repeated, "one footing logged five times is not a hotspot")
	require.NotContains(t, counts, wiggling, "a guardrail whose numbers wiggled is the same footing")
	require.Equal(t, 3, counts[changing], "three footings")
	require.Equal(t, 3, counts[flapping], "A, B, A is three changes, not two distinct footings")
	require.Equal(t, 3, counts[viaParked], "a flap through a parked decision counts")
}
