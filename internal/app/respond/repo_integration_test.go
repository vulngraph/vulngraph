//go:build integration

package respond

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// Requires `docker compose up` and applied migrations (graph migrate).
func TestCHRepo_RecordAndList(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	target := "finding-" + time.Now().Format("150405.000000")
	ts := time.Now().Truncate(time.Second)
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE audit_events DELETE WHERE target_id = ?", target)
	})

	ev := AuditEvent{
		TS: ts, Actor: "agent", Action: "decision",
		TargetType: "finding", TargetID: target, Details: `{"outcome":"escalated"}`,
	}
	require.NoError(t, repo.Record(ctx, ev))

	events, err := repo.List(ctx, 100)
	require.NoError(t, err)

	var mine []AuditEvent
	for _, e := range events {
		if e.TargetID == target {
			mine = append(mine, e)
		}
	}
	require.Len(t, mine, 1)
	require.Equal(t, "agent", mine[0].Actor)
	require.Equal(t, "decision", mine[0].Action)
	require.Contains(t, mine[0].Details, "escalated")
	require.NotEmpty(t, mine[0].ID, "a correlation id is assigned")
}

// TestCHRepo_DecisionsSummary_HotspotsRespectLimitParameter is the regression
// test for selectEscalationHotspots' LIMIT going from a hardcoded literal (5)
// to a real query parameter (hotspotLimit) — a hardcoded literal can drift
// out of sync with the count claimed elsewhere; a shared parameter cannot.
// This proves the ClickHouse driver actually accepts LIMIT
// as a `?` placeholder (not all drivers do) and that the cap is enforced:
// more than hotspotLimit distinct findings qualify (each escalated >=3
// times), but the summary returns at most hotspotLimit of them.
func TestCHRepo_DecisionsSummary_HotspotsRespectLimitParameter(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	suffix := time.Now().Format("150405.000000")
	ts := time.Now().Truncate(time.Second)
	var targets []string
	for i := 0; i < hotspotLimit+1; i++ {
		targets = append(targets, "hotspot-"+suffix+"-"+string(rune('a'+i)))
	}
	t.Cleanup(func() {
		for _, target := range targets {
			_ = ch.Exec(ctx, "ALTER TABLE audit_events DELETE WHERE target_id = ?", target)
		}
	})

	for _, target := range targets {
		for i := 0; i < 3; i++ { // HAVING n >= 3
			require.NoError(t, repo.Record(ctx, AuditEvent{
				TS: ts, Actor: "agent", Action: "decision",
				TargetType: "finding", TargetID: target, Details: fmt.Sprintf(`{"outcome":"escalated","evidence":"e%d"}`, i),
			}))
		}
	}

	hotspots, err := repo.EscalationHotspots(ctx)
	require.NoError(t, err)
	require.LessOrEqual(t, len(hotspots), hotspotLimit,
		"more than hotspotLimit findings qualified as hotspots, but the summary must cap at hotspotLimit")

	// hotspotLimit itself happens to equal the OLD hardcoded literal (5) today,
	// so the assertion above alone can't distinguish "parameterized correctly"
	// from "still hardcoded, coincidentally the same number". Call the query
	// with a DIFFERENT limit directly to prove the placeholder is genuinely
	// live, not decorative.
	var got int
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			got++
		}
		return nil
	}, selectEscalationHotspots, hotspotWindowDays, hotspotWindowDays, 2))
	require.Equal(t, 2, got, "the LIMIT parameter must actually constrain the result count, not just accept an arg and ignore it")
}

// Escalations older than the hotspot window are not a hotspot: the panel is a
// live "keeps coming back" signal, so a finding that stopped coming back drops
// off it.
func TestCHRepo_EscalationHotspots_HonourWindow(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	target := "hotspot-old-" + time.Now().Format("150405.000000")
	t.Cleanup(func() { _ = ch.Exec(ctx, "ALTER TABLE audit_events DELETE WHERE target_id = ?", target) })
	old := time.Now().Add(-(hotspotWindowDays + 1) * 24 * time.Hour).Truncate(time.Second)
	for i := 0; i < 3; i++ {
		require.NoError(t, repo.Record(ctx, AuditEvent{
			TS: old, Actor: "agent", Action: "decision",
			TargetType: "finding", TargetID: target, Details: fmt.Sprintf(`{"outcome":"escalated","evidence":"e%d"}`, i),
		}))
	}

	hotspots, err := repo.EscalationHotspots(ctx)
	require.NoError(t, err)
	for _, h := range hotspots {
		require.NotEqual(t, target, h.TargetID, "escalations older than the window are not a hotspot")
	}
}

// Requires `docker compose up` and applied migrations (graph migrate).
//
// TestCHRepo_ListDecisions_FiltersAndPaginate is the regression test for the
// bug this filter shipped to fix: GET /api/decisions used to have no filter
// support at any layer, so the Decisions list filtered client-side over
// whatever ~100-row page happened to be loaded, silently truncating a
// filtered view. This exercises the real selectDecisions predicates against
// ClickHouse, including that a filtered page's keyset cursor continues
// within the filtered set (never leaking unfiltered rows back in on page 2).
func TestCHRepo_ListDecisions_FiltersAndPaginate(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	prefix := "filter-test-" + time.Now().Format("150405.000000") + "-"
	base := time.Now().Truncate(time.Second)
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE audit_events DELETE WHERE target_id LIKE ?", prefix+"%")
	})

	// Five decisions spanning distinct ts (newest first once inserted), mixing
	// outcome/action_class/safety so each filter has both matching and
	// non-matching rows to distinguish from "no filter applied".
	rows := []struct {
		id      string
		offset  time.Duration
		details string
	}{
		{"esc-remediate-1", 4 * time.Second, `{"outcome":"escalated","action_class":"remediate","safety_band":"caution"}`},
		{"esc-isolate-1", 3 * time.Second, `{"outcome":"escalated","action_class":"isolate","safety_band":"risky"}`},
		{"parked-remediate-1", 2 * time.Second, `{"outcome":"parked_for_approval","action_class":"remediate","safety_band":"safe"}`},
		{"parked-remediate-2", 1 * time.Second, `{"outcome":"parked_for_approval","action_class":"remediate","safety_band":"safe"}`},
		{"suppressed-remediate-1", 0, `{"outcome":"suppressed_by_verdict","action_class":"remediate","safety_band":"safe"}`},
	}
	for _, r := range rows {
		target := prefix + r.id
		require.NoError(t, repo.Record(ctx, AuditEvent{
			TS: base.Add(r.offset), Actor: "agent", Action: "decision",
			TargetType: "finding", TargetID: target, Details: r.details,
		}))
	}
	mineOnly := func(events []AuditEvent) []AuditEvent {
		var out []AuditEvent
		for _, e := range events {
			if strings.HasPrefix(e.TargetID, prefix) {
				out = append(out, e)
			}
		}
		return out
	}

	t.Run("by outcome", func(t *testing.T) {
		events, err := repo.ListDecisions(ctx, time.Time{}, "", 100, DecisionFilter{Outcome: "escalated"})
		require.NoError(t, err)
		mine := mineOnly(events)
		require.Len(t, mine, 2)
		for _, e := range mine {
			require.Contains(t, e.Details, `"outcome":"escalated"`)
		}
	})

	t.Run("by action_class", func(t *testing.T) {
		events, err := repo.ListDecisions(ctx, time.Time{}, "", 100, DecisionFilter{ActionClass: "isolate"})
		require.NoError(t, err)
		mine := mineOnly(events)
		require.Len(t, mine, 1)
		require.Equal(t, prefix+"esc-isolate-1", mine[0].TargetID)
	})

	t.Run("needs_action unions escalated and parked", func(t *testing.T) {
		events, err := repo.ListDecisions(ctx, time.Time{}, "", 100, DecisionFilter{Outcome: OutcomeNeedsAction})
		require.NoError(t, err)
		mine := mineOnly(events)
		require.Len(t, mine, 4)
	})

	t.Run("safe_to_fix excludes observe-free-but-suppressed and non-safe rows", func(t *testing.T) {
		events, err := repo.ListDecisions(ctx, time.Time{}, "", 100, DecisionFilter{Outcome: OutcomeSafeToFix})
		require.NoError(t, err)
		mine := mineOnly(events)
		// safety=safe AND action_class!=observe AND outcome!=suppressed_by_verdict:
		// only parked-remediate-1 and parked-remediate-2 qualify; suppressed-remediate-1
		// is safety=safe too but excluded by the outcome!=suppressed_by_verdict leg.
		require.Len(t, mine, 2)
	})

	t.Run("outcome and action_class AND together", func(t *testing.T) {
		events, err := repo.ListDecisions(ctx, time.Time{}, "", 100, DecisionFilter{Outcome: "escalated", ActionClass: "remediate"})
		require.NoError(t, err)
		mine := mineOnly(events)
		require.Len(t, mine, 1)
		require.Equal(t, prefix+"esc-remediate-1", mine[0].TargetID)
	})

	t.Run("pagination stays within the filtered set", func(t *testing.T) {
		// limit=2 forces an actual page boundary WITHIN this test's own fixture
		// rows (they are the newest four remediate rows in the table, all
		// inserted moments ago), so page 2 is proven to contain the specific
		// remaining rows rather than asserted vacuously over an empty page —
		// an earlier version of this test used limit=100, which returned the
		// whole filtered set on page 1 and left page 2 empty by construction
		// (nothing to assert), passing unchanged even if the cursor seek had
		// silently dropped the action_class predicate entirely.
		filter := DecisionFilter{ActionClass: "remediate"}
		page1, err := repo.ListDecisions(ctx, time.Time{}, "", 2, filter)
		require.NoError(t, err)
		mine1 := mineOnly(page1)
		require.Len(t, mine1, 2, "newest two remediate rows: esc-remediate-1, parked-remediate-1")
		require.Equal(t, prefix+"esc-remediate-1", mine1[0].TargetID)
		require.Equal(t, prefix+"parked-remediate-1", mine1[1].TargetID)

		last := mine1[len(mine1)-1]
		page2, err := repo.ListDecisions(ctx, last.TS, last.ID, 2, filter)
		require.NoError(t, err)
		mine2 := mineOnly(page2)
		require.Len(t, mine2, 2, "next two remediate rows: parked-remediate-2, suppressed-remediate-1")
		require.Equal(t, prefix+"parked-remediate-2", mine2[0].TargetID)
		require.Equal(t, prefix+"suppressed-remediate-1", mine2[1].TargetID)
		for _, e := range mine2 {
			require.NotEqual(t, mine1[0].ID, e.ID, "page 2 must not repeat a page-1 row")
			require.NotEqual(t, mine1[1].ID, e.ID, "page 2 must not repeat a page-1 row")
		}
	})
}

// TestCHRepo_DecisionGroups_DerivesTheSummary pins the one-scan grouped read
// against real ClickHouse JSON parsing: totals, quick wins and every tally
// come out of selectDecisionGroups as the per-field queries it replaced
// produced them, scoped here to this test's rows. A null or absent
// sample_count, or details that do not parse, is an unknown reason.
func TestCHRepo_DecisionGroups_DerivesTheSummary(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	prefix := "groups-test-" + time.Now().Format("150405.000000") + "-"
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE audit_events DELETE WHERE target_id LIKE ?", prefix+"%")
	})
	details := []string{
		`{"outcome":"escalated","action_class":"remediate","safety_band":"safe","confidence_band":"insufficient","escalation_reason":"insufficient_confidence","sample_count":0}`,
		`{"outcome":"suppressed_by_verdict","action_class":"remediate","safety_band":"safe"}`,
		`{"outcome":"observed","action_class":"observe","safety_band":"safe","confidence_band":"high","sample_count":9}`,
		`{"outcome":"parked_for_approval","action_class":"isolate","safety_band":"caution","confidence_band":"insufficient","sample_count":2}`,
		`not json`,
		`{"confidence_band":"insufficient","sample_count":null}`,
	}
	ts := time.Now().Truncate(time.Second)
	for i, d := range details {
		require.NoError(t, repo.Record(ctx, AuditEvent{TS: ts.Add(time.Duration(i) * time.Second), Actor: "agent",
			Action: "decision", TargetType: "finding", TargetID: prefix + string(rune('a'+i)), Details: d}))
	}

	scoped := strings.Replace(selectDecisionGroups, "WHERE action = 'decision'", "WHERE action = 'decision' AND target_id LIKE ?", 1)
	require.NotEqual(t, selectDecisionGroups, scoped, "the scope predicate must apply")
	s := DecisionsSummary{ActionClasses: map[string]int{}, ConfidenceBands: map[string]int{},
		EscalationReasons: map[string]int{}, ConfidenceReasons: map[string]int{}}
	require.NoError(t, repo.decisionGroups(ctx, &s, scoped, prefix+"%"))

	require.Equal(t, 6, s.Total)
	require.Equal(t, 1, s.Escalated)
	require.Equal(t, 1, s.Observed)
	require.Equal(t, 1, s.Parked)
	require.Equal(t, 1, s.SuppressedByVerdict)
	require.Equal(t, 1, s.QuickWins, "safe, not observe, not suppressed by a verdict")
	require.Equal(t, map[string]int{"remediate": 2, "observe": 1, "isolate": 1}, s.ActionClasses)
	require.Equal(t, map[string]int{"insufficient": 3, "high": 1}, s.ConfidenceBands)
	require.Equal(t, map[string]int{EscalationInsufficientConfidence: 1}, s.EscalationReasons)
	require.Equal(t, map[string]int{"cold_start": 1, "thin_history": 1, "measured": 1, "unknown": 3}, s.ConfidenceReasons)
	require.Equal(t, 1, s.ColdStartEscalations)

	// The whole-trail read runs both legs and keeps the tallies initialised.
	whole, err := repo.DecisionsSummary(ctx)
	require.NoError(t, err)
	require.GreaterOrEqual(t, whole.Total, 6)
	require.NotNil(t, whole.ConfidenceReasons)
}
