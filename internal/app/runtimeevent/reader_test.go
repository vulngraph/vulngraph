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

	t.Run("a workload reads its own id for the last 7 days", func(t *testing.T) {
		store := &fakeSummaries{sums: []RuleSummary{{Rule: "r"}}}
		r, now := readerAt(store, nil)
		got, err := r.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.Len(t, got.Rules, 1)
		require.Equal(t, []string{"asset"}, store.calls)
		require.Equal(t, []string{deployment.ID}, store.ids)
		require.Equal(t, now.Add(-7*24*time.Hour), store.since)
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
		r, _ := readerAt(store, nil)
		_, err := r.ForAsset(context.Background(), ownedPod)
		require.NoError(t, err)
		require.Equal(t, []string{"pod"}, store.calls)
		require.Equal(t, []string{ownedPod.ID, deployment.ID}, store.ids)
		require.Equal(t, "shop", store.ns)
		require.Equal(t, "web-7d9-abc", store.pod)
	})
	t.Run("a pod with no owner workload reads its own id twice", func(t *testing.T) {
		store := &fakeSummaries{}
		r, _ := readerAt(store, nil)
		_, err := r.ForAsset(context.Background(), barePod)
		require.NoError(t, err)
		require.Equal(t, []string{barePod.ID, barePod.ID}, store.ids)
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
	require.Equal(t, now.Add(-Retention), store.since)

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
}

func (f *fakeExpectations) ForAssets(_ context.Context, ids []string) ([]Expectation, error) {
	f.ids = ids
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
		require.Equal(t, StatusProposed, page.Rules[0].Expected.Status, "the pod's own mark wins")
		require.Equal(t, []string{"shell", "write below etc", "curl"}, rules(page))
	})

	t.Run("a mark exactly at its expiry has lapsed", func(t *testing.T) {
		rd, now := readerAt(store(), fakeGetter{})
		rd.WithExpectations(&fakeExpectations{marks: []Expectation{mark(deployment.ID, "shell", StatusConfirmed, now)}})
		page, err := rd.ForAsset(context.Background(), deployment)
		require.NoError(t, err)
		require.True(t, page.Rules[0].Expected.Lapsed)
	})
}
