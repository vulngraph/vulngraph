package assetctx

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

type fakeEvents struct {
	sums []runtimeevent.RuleSummary
	more bool
	err  error
	got  asset.Asset
}

func (f *fakeEvents) ForAsset(_ context.Context, a asset.Asset) (runtimeevent.SummaryPage, error) {
	f.got = a
	return runtimeevent.SummaryPage{Rules: f.sums, More: f.more}, f.err
}

func summary(rule string) runtimeevent.RuleSummary {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	return runtimeevent.RuleSummary{
		Source: runtimeevent.SourceFalco, Rule: rule, FirstSeen: at.Add(-time.Hour), LastSeen: at, ActiveHours: 2,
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
