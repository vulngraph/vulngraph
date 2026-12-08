package runtimeevent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// fakeSummaries records the read it was asked for.
type fakeSummaries struct {
	sums  []RuleSummary
	more  bool
	err   error
	calls []string
	since time.Time
	ids   []string
	ns    string
	pod   string
}

func (f *fakeSummaries) ForAsset(_ context.Context, id string, since time.Time) (SummaryPage, error) {
	f.calls, f.ids, f.since = append(f.calls, "asset"), []string{id}, since
	return SummaryPage{Rules: f.sums, More: f.more}, f.err
}

func (f *fakeSummaries) ForPod(_ context.Context, podID, ownerID, ns, pod string, since time.Time) (SummaryPage, error) {
	f.calls, f.ids, f.ns, f.pod, f.since = append(f.calls, "pod"), []string{podID, ownerID}, ns, pod, since
	return SummaryPage{Rules: f.sums, More: f.more}, f.err
}

func (f *fakeSummaries) Unmatched(_ context.Context, cluster string, since time.Time) (SummaryPage, error) {
	f.calls, f.ids, f.since = append(f.calls, "unmatched"), []string{cluster}, since
	return SummaryPage{Rules: f.sums, More: f.more}, f.err
}

type fakeGetter map[string]asset.Asset

func (g fakeGetter) Get(_ context.Context, id string) (asset.Asset, error) {
	a, ok := g[id]
	if !ok {
		return asset.Asset{}, asset.ErrNotFound
	}
	return a, nil
}

func readerAt(store Summaries, assets AssetGetter) (*Reader, time.Time) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	r := NewReader(store, assets)
	r.now = func() time.Time { return now }
	return r, now
}

func TestReader_ForAsset(t *testing.T) {
	deployment := asset.Asset{ID: "prod/deployment/shop/web", Type: "k8s_deployment", Region: "prod"}
	ownedPod := asset.Asset{
		ID: "prod/pod/shop/web-7d9-abc", Name: "web-7d9-abc", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"namespace": "shop", "owner_kind": "Deployment", "owner_name": "web"},
	}
	barePod := asset.Asset{
		ID: "prod/pod/shop/solo", Name: "solo", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"namespace": "shop"},
	}
	cluster := asset.Asset{ID: "prod/cluster", Type: "k8s_cluster", Region: "prod"}

	t.Run("a workload reads its own id from the start of the oldest of the 168 hour buckets", func(t *testing.T) {
		store := &fakeSummaries{sums: []RuleSummary{{Rule: "r"}}}
		r, now := readerAt(store, nil)
		got, err := r.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.Len(t, got.Rules, 1)
		require.Equal(t, []string{"asset"}, store.calls)
		require.Equal(t, []string{deployment.ID}, store.ids)
		require.Equal(t, now.Add(-167*time.Hour), store.since, "12:00 now: the window begins 167 whole hours earlier")
		require.Equal(t, deployment.ID, got.MarkAssetID)
	})
	t.Run("the cluster asset reads its own id", func(t *testing.T) {
		store := &fakeSummaries{}
		r, _ := readerAt(store, nil)
		_, err := r.ForAsset(context.Background(), cluster)
		require.NoError(t, err)
		require.Equal(t, []string{"asset"}, store.calls)
		require.Equal(t, []string{"prod/cluster"}, store.ids)
	})
	t.Run("the more flag reaches the caller", func(t *testing.T) {
		r, _ := readerAt(&fakeSummaries{sums: []RuleSummary{{Rule: "r"}}, more: true}, nil)
		got, err := r.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.True(t, got.More)
	})
	t.Run("a pod reads its own id and its owner's, narrowed to the pod", func(t *testing.T) {
		store := &fakeSummaries{}
		r, _ := readerAt(store, fakeGetter{deployment.ID: deployment})
		got, err := r.ForAsset(context.Background(), ownedPod)
		require.NoError(t, err)
		require.Equal(t, deployment.ID, got.MarkAssetID, "new marks from the pod's page go on its workload")
		require.Equal(t, []string{"pod"}, store.calls)
		require.Equal(t, []string{ownedPod.ID, deployment.ID}, store.ids)
		require.Equal(t, "shop", store.ns)
		require.Equal(t, "web-7d9-abc", store.pod)
	})
	t.Run("a pod with no owner workload reads its own id twice", func(t *testing.T) {
		store := &fakeSummaries{}
		r, _ := readerAt(store, fakeGetter{})
		got, err := r.ForAsset(context.Background(), barePod)
		require.NoError(t, err)
		require.Equal(t, []string{barePod.ID, barePod.ID}, store.ids)
		require.Equal(t, barePod.ID, got.MarkAssetID)
	})
	t.Run("a pod whose owner is not in the inventory takes its own marks", func(t *testing.T) {
		r, _ := readerAt(&fakeSummaries{}, fakeGetter{})
		got, err := r.ForAsset(context.Background(), ownedPod)
		require.NoError(t, err)
		require.Equal(t, ownedPod.ID, got.MarkAssetID)
	})
	t.Run("the window is hour aligned wherever now falls in the hour", func(t *testing.T) {
		for _, now := range []time.Time{
			time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC),
			time.Date(2026, 12, 8, 12, 59, 59, 999, time.UTC),
			time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC),
			time.Date(2026, 12, 8, 23, 30, 0, 0, time.FixedZone("x", 5*3600)),
		} {
			since := windowStart(now)
			require.Zero(t, since.Minute()+since.Second()+since.Nanosecond())
			end := now.UTC().Truncate(time.Hour).Add(time.Hour)
			require.Equal(t, 168*time.Hour, end.Sub(since), "168 hour buckets end with the current hour")
		}
	})
	t.Run("a failed read is an error, never an empty list", func(t *testing.T) {
		store := &fakeSummaries{err: errors.New("clickhouse down")}
		r, _ := readerAt(store, nil)
		got, err := r.ForAsset(context.Background(), deployment)
		require.Error(t, err)
		require.Empty(t, got.Rules)
	})
	t.Run("by id: unknown asset is asset.ErrNotFound", func(t *testing.T) {
		r, _ := readerAt(&fakeSummaries{}, fakeGetter{})
		_, err := r.ForAssetID(context.Background(), "nope")
		require.ErrorIs(t, err, asset.ErrNotFound)
	})
	t.Run("by id: a pod resolves through its asset", func(t *testing.T) {
		store := &fakeSummaries{}
		r, _ := readerAt(store, fakeGetter{ownedPod.ID: ownedPod})
		_, err := r.ForAssetID(context.Background(), ownedPod.ID)
		require.NoError(t, err)
		require.Equal(t, []string{"pod"}, store.calls)
	})
}

func TestReader_Unmatched(t *testing.T) {
	store := &fakeSummaries{sums: []RuleSummary{{Rule: "r"}}}
	r, now := readerAt(store, nil)
	got, err := r.Unmatched(context.Background(), "prod")
	require.NoError(t, err)
	require.Len(t, got.Rules, 1)
	require.Equal(t, []string{"prod"}, store.ids)
	require.Equal(t, windowStart(now), store.since)

	store.err = errors.New("down")
	_, err = r.Unmatched(context.Background(), "prod")
	require.Error(t, err)
}

func TestViews_SeverityAbsentWhenTheSensorGaveNone(t *testing.T) {
	v := Views([]RuleSummary{{Source: SourceTetragon, Rule: "r", Latest: Event{Args: "a"}}})
	require.Len(t, v, 1)
	require.Empty(t, v[0].Severity)
	require.Equal(t, "a", v[0].Latest.Args)
	require.Equal(t, []View{}, Views(nil))
}

type fakeExpectations struct {
	marks []Expectation
	err   error
	ids   []string
	rules []RuleKey
}

func (f *fakeExpectations) ForAssets(_ context.Context, ids []string, rules []RuleKey) ([]Expectation, error) {
	f.ids, f.rules = ids, rules
	return f.marks, f.err
}

func ruleAt(rule string, severity string, hours ...time.Time) RuleSummary {
	return RuleSummary{Source: SourceFalco, Rule: rule, ActiveHourStarts: hours, Latest: Event{Severity: severity}}
}

func TestReader_ExpectedMarks(t *testing.T) {
	deployment := asset.Asset{ID: "prod/deployment/shop/web", Type: "k8s_deployment", Region: "prod"}
	pod := asset.Asset{
		ID: "prod/pod/shop/web-1", Name: "web-1", Type: "k8s_pod", Region: "prod",
		Metadata: map[string]string{"namespace": "shop", "owner_kind": "Deployment", "owner_name": "web"},
	}
	store := func() *fakeSummaries {
		return &fakeSummaries{sums: []RuleSummary{
			ruleAt("shell", "critical"), ruleAt("write below etc", "error"), ruleAt("curl", "notice"),
		}}
	}
	live := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	lapsed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	mark := func(assetID, rule, status string, expires time.Time) Expectation {
		return Expectation{AssetID: assetID, Source: SourceFalco, Rule: rule, Status: status, ExpiresAt: expires, Reason: "r"}
	}
	rules := func(p SummaryPage) []string {
		var out []string
		for _, s := range p.Rules {
			out = append(out, s.Rule)
		}
		return out
	}

	t.Run("confirmed live marks sort after the rest, each group keeps its order", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		rd.WithExpectations(&fakeExpectations{marks: []Expectation{
			mark(deployment.ID, "shell", StatusConfirmed, live), mark(deployment.ID, "curl", StatusConfirmed, live),
		}})
		page, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.True(t, page.ExpectationsKnown)
		require.Equal(t, []string{"write below etc", "shell", "curl"}, rules(page))
	})

	t.Run("proposed and lapsed marks stay in place and say so", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		rd.WithExpectations(&fakeExpectations{marks: []Expectation{
			mark(deployment.ID, "shell", StatusProposed, live), mark(deployment.ID, "curl", StatusConfirmed, lapsed),
		}})
		page, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.Equal(t, []string{"shell", "write below etc", "curl"}, rules(page))
		require.False(t, page.Rules[0].Expected.Lapsed)
		require.True(t, page.Rules[2].Expected.Lapsed)
		require.Nil(t, page.Rules[1].Expected)
	})

	t.Run("a failed read is unknown, with no marks and the original order", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		rd.WithExpectations(&fakeExpectations{err: errors.New("pg down")})
		page, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err, "the events are still returned")
		require.False(t, page.ExpectationsKnown)
		require.Equal(t, []string{"shell", "write below etc", "curl"}, rules(page))
		for _, s := range page.Rules {
			require.Nil(t, s.Expected)
		}
	})

	t.Run("unwired is unknown", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		page, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.False(t, page.ExpectationsKnown)
	})

	t.Run("a pod reads its own marks and its owner's, its own first", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		exp := &fakeExpectations{marks: []Expectation{
			mark(deployment.ID, "shell", StatusConfirmed, live), mark(pod.ID, "shell", StatusProposed, live),
			mark(deployment.ID, "curl", StatusConfirmed, live),
		}}
		rd.WithExpectations(exp)
		page, err := rd.ForAsset(context.Background(), pod)
		require.NoError(t, err)
		require.Equal(t, []string{pod.ID, deployment.ID}, exp.ids)
		require.Equal(t, []string{"write below etc", "shell", "curl"}, rules(page))
		require.Equal(t, deployment.ID, page.Rules[1].Expected.AssetID, "the workload's confirmed mark counts; the pod's proposal does not shadow it")
	})

	t.Run("a pod's own mark wins when neither counts", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		rd.WithExpectations(&fakeExpectations{marks: []Expectation{
			mark(deployment.ID, "shell", StatusProposed, live), mark(pod.ID, "shell", StatusProposed, live),
		}})
		page, err := rd.ForAsset(context.Background(), pod)
		require.NoError(t, err)
		require.Equal(t, pod.ID, page.Rules[0].Expected.AssetID)
	})

	t.Run("an agent's proposal or a lapsed mark on the pod does not hide the workload's confirmed mark", func(t *testing.T) {
		for name, podMark := range map[string]Expectation{
			"proposed": mark(pod.ID, "shell", StatusProposed, live),
			"lapsed":   mark(pod.ID, "shell", StatusConfirmed, lapsed),
		} {
			t.Run(name, func(t *testing.T) {
				rd, _ := readerAt(store(), fakeGetter{})
				rd.WithExpectations(&fakeExpectations{marks: []Expectation{podMark, mark(deployment.ID, "shell", StatusConfirmed, live)}})
				page, err := rd.ForAsset(context.Background(), pod)
				require.NoError(t, err)
				shell := page.Rules[len(page.Rules)-1]
				require.Equal(t, "shell", shell.Rule, "a mark that counts sorts last")
				require.True(t, shell.Expected.Counts())
				require.Equal(t, deployment.ID, shell.Expected.AssetID)
			})
		}
	})

	t.Run("only the page's rules are read", func(t *testing.T) {
		rd, _ := readerAt(store(), fakeGetter{})
		exp := &fakeExpectations{}
		rd.WithExpectations(exp)
		_, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.Equal(t, []RuleKey{{SourceFalco, "shell"}, {SourceFalco, "write below etc"}, {SourceFalco, "curl"}}, exp.rules)
	})

	t.Run("a mark exactly at its expiry has lapsed", func(t *testing.T) {
		rd, now := readerAt(store(), fakeGetter{})
		rd.WithExpectations(&fakeExpectations{marks: []Expectation{mark(deployment.ID, "shell", StatusConfirmed, now)}})
		page, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.True(t, page.Rules[0].Expected.Lapsed)
	})
}
