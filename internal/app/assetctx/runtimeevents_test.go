package assetctx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

type fakeEvents struct {
	sums   []runtimeevent.RuleSummary
	more   bool
	known  bool
	err    error
	got    asset.Asset
	impact *runtimeevent.Impact
}

func (f *fakeEvents) ForAsset(_ context.Context, a asset.Asset) (runtimeevent.SummaryPage, error) {
	f.got = a
	return runtimeevent.SummaryPage{Rules: f.sums, More: f.more, ExpectationsKnown: f.known, Impact: f.impact}, f.err
}

func summary(rule string) runtimeevent.RuleSummary {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	return runtimeevent.RuleSummary{
		Source: runtimeevent.SourceFalco, Rule: rule, FirstSeen: at.Add(-time.Hour), LastSeen: at, ActiveHours: 2, ActiveHourStarts: []time.Time{at.Add(-time.Hour), at},
		Latest: runtimeevent.Event{
			Severity: "warning", Namespace: "shop", Pod: "web-1", Container: "web", Image: "img:1",
			Node: "n1", Binary: "/bin/sh", Args: "sh -i", Message: "shell",
		},
	}
}

func TestInvestigate_RuntimeEvents(t *testing.T) {
	invest := func(e RuntimeEvents) map[string]any {
		svc := NewService(fakeBlast{a: testAsset}, assetFindingsByID())
		if e != nil {
			svc.WithRuntimeEvents(e)
		}
		return svc.Investigate(context.Background(), testAsset, match, 20)
	}

	t.Run("events are present with the sampling note", func(t *testing.T) {
		reader := &fakeEvents{sums: []runtimeevent.RuleSummary{summary("Terminal shell"), summary("Read sensitive file")}}
		out := invest(reader)
		require.Equal(t, testAsset.ID, reader.got.ID)
		require.Equal(t, true, out["runtime_events_known"])
		require.Equal(t, RuntimeEventsNote, out["runtime_events_note"])
		require.Contains(t, RuntimeEventsNote, "not counts")
		require.Contains(t, RuntimeEventsNote, "not evidence")
		views, ok := out["runtime_events"].([]runtimeevent.View)
		require.True(t, ok)
		require.Len(t, views, 2)

		b, err := json.Marshal(views[0])
		require.NoError(t, err)
		var got map[string]any
		require.NoError(t, json.Unmarshal(b, &got))
		require.Equal(t, "falco", got["source"])
		require.Equal(t, "warning", got["severity"])
		require.Equal(t, float64(2), got["active_hours"])
		require.NotContains(t, got, "active_hour_starts", "the bundle keeps the count, not the hours")
		require.Equal(t, "2026-12-08T10:00:00Z", got["last_seen"])
		latest := got["latest"].(map[string]any)
		require.Equal(t, "sh -i", latest["args"])
		require.Equal(t, "web-1", latest["pod"])
	})
	t.Run("the summary says it neutrally and only for events read", func(t *testing.T) {
		with := invest(&fakeEvents{sums: []runtimeevent.RuleSummary{summary("a"), summary("b")}})
		require.Contains(t, with["investigation_summary"], "runtime events seen for 2 rules in 7 days")
		one := invest(&fakeEvents{sums: []runtimeevent.RuleSummary{summary("a")}})
		require.Contains(t, one["investigation_summary"], "runtime events seen for 1 rule in 7 days")
		none := invest(&fakeEvents{})
		require.NotContains(t, none["investigation_summary"], "runtime events")
		require.Equal(t, invest(nil)["investigation_summary"], none["investigation_summary"])
	})
	t.Run("an asset with no events is known and empty", func(t *testing.T) {
		out := invest(&fakeEvents{})
		require.Equal(t, true, out["runtime_events_known"])
		require.Equal(t, []runtimeevent.View{}, out["runtime_events"])
	})
	t.Run("a failed read is unknown with no events", func(t *testing.T) {
		out := invest(&fakeEvents{err: errors.New("clickhouse down")})
		require.Equal(t, false, out["runtime_events_known"])
		require.NotContains(t, out, "runtime_events")
		require.NotContains(t, out, "runtime_events_note")
		require.NotEmpty(t, out["runtime_events_reason"])
		require.NotContains(t, out["investigation_summary"], "runtime events")
		require.Equal(t, true, out["findings_known"], "an events failure does not fail the rest of the bundle")
	})
	t.Run("no reader wired is unknown with no events", func(t *testing.T) {
		out := invest(nil)
		require.Equal(t, false, out["runtime_events_known"])
		require.NotContains(t, out, "runtime_events")
		require.NotEmpty(t, out["runtime_events_reason"])
	})
}

func TestInvestigate_RuntimeEventsAreCappedAndSayAtLeast(t *testing.T) {
	invest := func(e *fakeEvents) map[string]any {
		return NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithRuntimeEvents(e).
			Investigate(context.Background(), testAsset, match, 20)
	}
	rules := func(n int) []runtimeevent.RuleSummary {
		var out []runtimeevent.RuleSummary
		for i := range n {
			out = append(out, summary(fmt.Sprintf("rule-%02d", i)))
		}
		return out
	}

	t.Run("a page beyond the cap is cut to the newest rules and flagged", func(t *testing.T) {
		out := invest(&fakeEvents{sums: rules(50), more: true})
		require.Len(t, out["runtime_events"], maxBundleRuntimeRules)
		require.Equal(t, true, out["runtime_events_count_at_least"])
		require.Contains(t, out["investigation_summary"], "runtime events seen for at least 20 rules in 7 days")
	})
	t.Run("the cap keeps the reader's order", func(t *testing.T) {
		out := invest(&fakeEvents{sums: rules(50), more: true})
		views := out["runtime_events"].([]runtimeevent.View)
		require.Equal(t, "rule-00", views[0].Rule)
		require.Equal(t, "rule-19", views[maxBundleRuntimeRules-1].Rule)
	})
	t.Run("a complete short list is exact", func(t *testing.T) {
		out := invest(&fakeEvents{sums: rules(3)})
		require.NotContains(t, out, "runtime_events_count_at_least")
		require.Contains(t, out["investigation_summary"], "runtime events seen for 3 rules in 7 days")
		require.NotContains(t, out["investigation_summary"], "at least 3 rules")
	})
	t.Run("exactly the cap with nothing more is exact", func(t *testing.T) {
		out := invest(&fakeEvents{sums: rules(maxBundleRuntimeRules)})
		require.NotContains(t, out, "runtime_events_count_at_least")
	})
	t.Run("more rules exist than a short page holds", func(t *testing.T) {
		out := invest(&fakeEvents{sums: rules(2), more: true})
		require.Equal(t, true, out["runtime_events_count_at_least"])
		require.Contains(t, out["investigation_summary"], "at least 2 rules")
	})
}

// The bundle reaches assistants whole, so its runtime-events section has a
// stated size: 20 rules, each with every free-text field at the longest ingest
// allows and made of characters that JSON escapes to six bytes.
func TestInvestigate_RuntimeEventsSectionStaysUnderItsByteBound(t *testing.T) {
	const maxRuntimeEventsBytes = 400 << 10
	name := strings.Repeat("<", 253)
	var sums []runtimeevent.RuleSummary
	for range 50 {
		sums = append(sums, runtimeevent.RuleSummary{
			Source: runtimeevent.SourceFalco, Rule: strings.Repeat("<", 200), ActiveHours: 168,
			FirstSeen: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), LastSeen: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
			Latest: runtimeevent.Event{
				Severity: "informational", Namespace: name, Pod: name, Container: name, Image: name, Node: name,
				Binary: strings.Repeat("<", 256), Args: strings.Repeat("<", 512), Message: strings.Repeat("<", 1024),
			},
		})
	}
	out := NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithRuntimeEvents(&fakeEvents{sums: sums, more: true}).
		Investigate(context.Background(), testAsset, match, 20)
	b, err := json.Marshal(out["runtime_events"])
	require.NoError(t, err)
	require.Less(t, len(b), maxRuntimeEventsBytes)
	require.Greater(t, len(b), 200<<10, "the fixture really is the worst case")
}

// memStore answers the Summaries reads over fixed rows the way the table does:
// a pod read matches either id and the pod's own namespace and name.
type memStore struct{ rows []runtimeevent.Row }

func (m memStore) ForAsset(_ context.Context, id string, _ time.Time) (runtimeevent.SummaryPage, error) {
	var out []runtimeevent.RuleSummary
	for _, r := range m.rows {
		if r.AssetID == id {
			out = append(out, summarise(r))
		}
	}
	return runtimeevent.SummaryPage{Rules: out}, nil
}

func (m memStore) ForPod(_ context.Context, podID, ownerID, ns, pod string, _ time.Time) (runtimeevent.SummaryPage, error) {
	var out []runtimeevent.RuleSummary
	for _, r := range m.rows {
		if (r.AssetID == podID || r.AssetID == ownerID) && r.Namespace == ns && r.Pod == pod {
			out = append(out, summarise(r))
		}
	}
	return runtimeevent.SummaryPage{Rules: out}, nil
}

func (m memStore) Unmatched(context.Context, string, time.Time) (runtimeevent.SummaryPage, error) {
	return runtimeevent.SummaryPage{}, nil
}

func summarise(r runtimeevent.Row) runtimeevent.RuleSummary {
	return runtimeevent.RuleSummary{Source: r.Source, Rule: r.Rule, FirstSeen: r.ObservedAt, LastSeen: r.ObservedAt, ActiveHours: 1, Latest: r.Event}
}

func TestInvestigate_RuntimeEventsStoredOnTheOwnerWorkload(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	ev := func(pod string) runtimeevent.Event {
		return runtimeevent.Event{Source: runtimeevent.SourceFalco, Rule: "Terminal shell", ObservedAt: at, Namespace: "shop", Pod: pod}
	}
	store := memStore{rows: []runtimeevent.Row{
		{AssetID: "prod/deployment/shop/web", Event: ev("web-7d9-abc")},
		{AssetID: "prod/deployment/shop/web", Event: ev("web-7d9-other")},
	}}
	pod := asset.Asset{
		ID: "prod/pod/shop/web-7d9-abc", Name: "web-7d9-abc", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"namespace": "shop", "owner_kind": "Deployment", "owner_name": "web"},
	}
	deployment := asset.Asset{ID: "prod/deployment/shop/web", Name: "web", Type: "k8s_deployment", Region: "prod"}

	svc := NewService(fakeBlast{a: pod}, assetFindingsByID()).WithRuntimeEvents(runtimeevent.NewReader(store, nil))
	out := svc.Investigate(context.Background(), pod, match, 20)
	views := out["runtime_events"].([]runtimeevent.View)
	require.Len(t, views, 1, "the pod finds its owner's events, only its own")
	require.Equal(t, "web-7d9-abc", views[0].Latest.Pod)

	out = NewService(fakeBlast{a: deployment}, assetFindingsByID()).WithRuntimeEvents(runtimeevent.NewReader(store, nil)).
		Investigate(context.Background(), deployment, match, 20)
	require.Len(t, out["runtime_events"].([]runtimeevent.View), 2, "the workload finds every pod's events")
}

func TestInvestigate_ExpectedMarks(t *testing.T) {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	marked := func(rule, status string, lapsed bool) runtimeevent.RuleSummary {
		s := summary(rule)
		s.Expected = &runtimeevent.Expectation{
			Status: status, Reason: "release job", SetBy: "a@x.example", AuthorKind: runtimeevent.AuthorPerson,
			SetAt: at, ExpiresAt: at.Add(24 * time.Hour), Lapsed: lapsed,
		}
		return s
	}
	invest := func(e *fakeEvents) map[string]any {
		return NewService(fakeBlast{a: testAsset}, assetFindingsByID()).WithRuntimeEvents(e).
			Investigate(context.Background(), testAsset, match, 20)
	}

	t.Run("marks travel with the views and are counted when known", func(t *testing.T) {
		out := invest(&fakeEvents{known: true, sums: []runtimeevent.RuleSummary{
			summary("a"), marked("b", runtimeevent.StatusConfirmed, false), marked("c", runtimeevent.StatusConfirmed, false),
		}})
		require.Equal(t, true, out["runtime_expectations_known"])
		views := out["runtime_events"].([]runtimeevent.View)
		require.Nil(t, views[0].Expected)
		require.Equal(t, "release job", views[1].Expected.Reason)
		require.False(t, views[1].Expected.Expired)
		require.Contains(t, out["investigation_summary"], "runtime events seen for 3 rules in 7 days, 2 marked expected")
	})
	t.Run("proposed and lapsed marks are not counted as expected", func(t *testing.T) {
		out := invest(&fakeEvents{known: true, sums: []runtimeevent.RuleSummary{
			marked("a", runtimeevent.StatusProposed, false), marked("b", runtimeevent.StatusConfirmed, true),
		}})
		require.NotContains(t, out["investigation_summary"], "marked expected")
		require.True(t, out["runtime_events"].([]runtimeevent.View)[1].Expected.Expired)
	})
	t.Run("no marks says nothing about expected", func(t *testing.T) {
		out := invest(&fakeEvents{known: true, sums: []runtimeevent.RuleSummary{summary("a")}})
		require.NotContains(t, out["investigation_summary"], "marked expected")
	})
	t.Run("marks that were not read are unknown and never counted", func(t *testing.T) {
		out := invest(&fakeEvents{known: false, sums: []runtimeevent.RuleSummary{summary("a"), marked("b", runtimeevent.StatusConfirmed, false)}})
		require.Equal(t, false, out["runtime_expectations_known"])
		require.NotEmpty(t, out["runtime_expectations_reason"])
		require.NotContains(t, out["investigation_summary"], "marked expected")
	})
}
