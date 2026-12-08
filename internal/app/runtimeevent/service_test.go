package runtimeevent

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type fakeStore struct {
	mu   sync.Mutex
	rows []Row
	err  error
}

func (f *fakeStore) Insert(_ context.Context, rows []Row) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.rows = append(f.rows, rows...)
	return nil
}

type fakeAssets struct {
	assets map[string]asset.Asset
	// also holds a second asset under an id another asset already has: the
	// inventory keys rows by (type, id), so one id can carry two types.
	also  []asset.Asset
	live  map[string]bool
	calls int
}

func (f *fakeAssets) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	f.calls++
	var out []asset.Asset
	for _, id := range ids {
		if a, ok := f.assets[id]; ok {
			out = append(out, a)
		}
		for _, a := range f.also {
			if a.ID == id {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

func (f *fakeAssets) LiveIDs(_ context.Context, ids []string) ([]string, error) {
	f.calls++
	var out []string
	for _, id := range ids {
		if f.live[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

type auditRow struct {
	action, targetType, targetID string
	details                      map[string]any
}

type fakeAudit struct{ rows []auditRow }

func (f *fakeAudit) Record(_ context.Context, action, targetType, targetID string, details map[string]any) {
	f.rows = append(f.rows, auditRow{action, targetType, targetID, details})
}

type rig struct {
	svc    *Service
	store  *fakeStore
	assets *fakeAssets
	audit  *fakeAudit
}

var admin = Principal{KeyID: "key-a", Scope: "runtime_events", OwnerRole: "admin"}

func podAsset(cluster, ns, name, ownerKind, owner string) asset.Asset {
	meta := map[string]string{"namespace": ns}
	if owner != "" {
		meta["owner_kind"], meta["owner_name"] = ownerKind, owner
	}
	return asset.Asset{ID: fmt.Sprintf("%s/pod/%s/%s", cluster, ns, name), Type: "k8s_pod", Region: cluster, Metadata: meta}
}

func newRig() *rig {
	as := &fakeAssets{assets: map[string]asset.Asset{}, live: map[string]bool{}}
	add := func(a asset.Asset) { as.assets[a.ID], as.live[a.ID] = a, true }
	for _, cluster := range []string{"prod", "staging"} {
		add(asset.Asset{ID: cluster + "/cluster", Type: "k8s_cluster", Region: cluster})
		add(asset.Asset{ID: cluster + "/deployment/shop/web", Type: "k8s_deployment", Region: cluster})
	}
	add(podAsset("prod", "shop", "web-5d8f7c9b6-x2k4q", "Deployment", "web"))
	add(podAsset("prod", "shop", "bare", "", ""))
	// Same pod name in another cluster, owned by a workload that does not exist there.
	add(podAsset("staging", "shop", "db-0", "StatefulSet", "db"))
	r := &rig{store: &fakeStore{}, assets: as, audit: &fakeAudit{}}
	r.svc = NewService(r.store, as, r.audit, auth.NewKeyedLimiter(600, 1200), auth.NewKeyedLimiter(600, 1200))
	r.svc.now = func() time.Time { return now }
	return r
}

func falcoBody(ns, pod string) string {
	fields := ""
	if pod != "" {
		fields = fmt.Sprintf(`,"output_fields":{"k8s.ns.name":%q,"k8s.pod.name":%q}`, ns, pod)
	}
	return `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z"` + fields + `}`
}

func tetragonBody(ns, pod, workload, kind string) string {
	return fmt.Sprintf(`{"process_exec":{"process":{"binary":"/bin/x","pod":{"namespace":%q,"name":%q,"workload":%q,"workload_kind":%q}}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`,
		ns, pod, workload, kind)
}

func (r *rig) deliver(cluster, body string) (Counts, error) {
	return r.svc.Deliver(context.Background(), admin, cluster, strings.NewReader(body))
}

func TestDeliver_MapsEventsToAssetsWithoutGuessing(t *testing.T) {
	for name, tc := range map[string]struct {
		cluster, body, want string
	}{
		"pod with a Deployment owner is the owner":   {"prod", falcoBody("shop", "web-5d8f7c9b6-x2k4q"), "prod/deployment/shop/web"},
		"bare pod is the pod":                        {"prod", falcoBody("shop", "bare"), "prod/pod/shop/bare"},
		"pod gone, Tetragon names an existing owner": {"prod", tetragonBody("shop", "web-gone-1", "web", "Deployment"), "prod/deployment/shop/web"},
		"pod gone, Tetragon owner asset absent":      {"prod", tetragonBody("shop", "api-gone-1", "api", "Deployment"), ""},
		"pod gone, Falco has no workload":            {"prod", falcoBody("shop", "web-gone-1"), ""},
		"pod gone, workload kind not a controller":   {"prod", tetragonBody("shop", "web-gone-1", "web", "ReplicaSet"), ""},
		"host-level event is the cluster":            {"prod", falcoBody("", ""), "prod/cluster"},
		"pod without a namespace is not guessed":     {"prod", `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z","output_fields":{"k8s.pod.name":"bare"}}`, ""},
		"same-named pod of another cluster":          {"prod", falcoBody("shop", "db-0"), ""},
		"owner absent in the pod's own cluster":      {"staging", falcoBody("shop", "db-0"), "staging/pod/shop/db-0"},
		"other cluster, same workload name":          {"staging", falcoBody("shop", "web-5d8f7c9b6-x2k4q"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig()
			counts, err := r.deliver(tc.cluster, tc.body)
			require.NoError(t, err)
			require.Len(t, r.store.rows, 1)
			require.Equal(t, tc.want, r.store.rows[0].AssetID)
			require.Equal(t, tc.cluster, r.store.rows[0].Cluster)
			require.Equal(t, now, r.store.rows[0].IngestedAt)
			wantMatched := 0
			if tc.want != "" {
				wantMatched = 1
			}
			require.Equal(t, Counts{Accepted: 1, Matched: wantMatched, Unmatched: 1 - wantMatched}, counts)
		})
	}
}

func TestDeliver_ADeadPodIsNotMatched(t *testing.T) {
	r := newRig()
	r.assets.live["prod/pod/shop/bare"] = false
	_, err := r.deliver("prod", falcoBody("shop", "bare"))
	require.NoError(t, err)
	require.Empty(t, r.store.rows[0].AssetID)

	r = newRig()
	r.assets.live["prod/deployment/shop/web"] = false
	_, err = r.deliver("prod", falcoBody("shop", "web-5d8f7c9b6-x2k4q"))
	require.NoError(t, err)
	require.Equal(t, "prod/pod/shop/web-5d8f7c9b6-x2k4q", r.store.rows[0].AssetID, "owner gone: the pod itself")
}

func TestDeliver_CountsAndLookupsPerRequest(t *testing.T) {
	r := newRig()
	exit := `{"process_exit":{"process":{}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`
	body := "[" + strings.Join([]string{falcoBody("shop", "bare"), falcoBody("shop", "bare"), falcoBody("", ""), falcoBody("shop", "nope"), exit}, ",") + "]"
	counts, err := r.deliver("prod", body)
	require.NoError(t, err)
	require.Equal(t, Counts{Accepted: 5, Matched: 3, Unmatched: 1, Ignored: 1}, counts)
	require.Len(t, r.store.rows, 4, "ignored events are not stored")
	require.LessOrEqual(t, r.assets.calls, 5, "cluster read and liveness, pod read, owner read, one liveness check")
}

func TestDeliver_UnknownClusterIsNotFound(t *testing.T) {
	for _, cluster := range []string{"nope", "prod/pod", "..", "", "a b", strings.Repeat("a", 300)} {
		r := newRig()
		_, err := r.deliver(cluster, falcoBody("", ""))
		require.ErrorIs(t, err, ErrClusterNotFound, cluster)
		require.Empty(t, r.store.rows)
		require.Len(t, r.audit.rows, 1)
		require.Equal(t, "cluster_not_found", r.audit.rows[0].details["reason"])
	}
	r := newRig()
	r.assets.live["prod/cluster"] = false
	_, err := r.deliver("prod", falcoBody("", ""))
	require.ErrorIs(t, err, ErrClusterNotFound, "a cluster asset that is not live")
}

func TestDeliver_RefusalsAreAuditedWithoutSubmittedText(t *testing.T) {
	r := newRig()
	_, err := r.svc.Deliver(context.Background(), Principal{KeyID: "k", Scope: "inventory", OwnerRole: "admin"}, "prod", strings.NewReader(falcoBody("", "")))
	require.ErrorIs(t, err, ErrForbidden)
	_, err = r.deliver("prod", `{"hello":"secret-value"}`)
	require.ErrorIs(t, err, ErrInvalid)
	_, err = r.deliver("evil\nname", falcoBody("", ""))
	require.ErrorIs(t, err, ErrClusterNotFound)
	r.store.err = fmt.Errorf("down")
	_, err = r.deliver("prod", falcoBody("", ""))
	require.Error(t, err)

	reasons := []string{}
	for _, row := range r.audit.rows {
		require.Equal(t, AuditActionRefused, row.action)
		reasons = append(reasons, row.details["reason"].(string))
		require.NotContains(t, fmt.Sprint(row.details), "secret-value")
	}
	require.Equal(t, []string{"forbidden", "invalid", "cluster_not_found", "error"}, reasons)
	require.Equal(t, "unknown", r.audit.rows[2].targetID, "an unusable cluster name is never audited verbatim")
	require.Equal(t, "prod", r.audit.rows[1].targetID)
	require.Equal(t, "k", r.audit.rows[0].details["runtime_events_key_id"])
}

func TestDeliver_ForbiddenReadsNothing(t *testing.T) {
	r := newRig()
	body := &countingReader{}
	_, err := r.svc.Deliver(context.Background(), Principal{}, "prod", body)
	require.ErrorIs(t, err, ErrForbidden)
	require.Zero(t, body.reads)
	require.Zero(t, r.assets.calls)
}

type countingReader struct{ reads int }

func (c *countingReader) Read([]byte) (int, error) { c.reads++; return 0, fmt.Errorf("read") }

func TestDeliver_RateLimitIsPerEventAndPerKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig()
		hundred := "[" + strings.TrimSuffix(strings.Repeat(falcoBody("", "")+",", 100), ",") + "]"
		for i := range 12 {
			_, err := r.deliver("prod", hundred)
			require.NoError(t, err, "request %d", i)
		}
		_, err := r.deliver("prod", hundred)
		var limited *RateLimitError
		require.ErrorAs(t, err, &limited)
		require.ErrorIs(t, err, ErrRateLimited)
		require.GreaterOrEqual(t, limited.RetryAfterSeconds(), 1)
		require.Len(t, r.store.rows, 1200, "a refused request stores nothing")
		require.Equal(t, "rate_limited", r.audit.rows[len(r.audit.rows)-1].details["reason"])

		other := Principal{KeyID: "key-b", Scope: "runtime_events", OwnerRole: "admin"}
		_, err = r.svc.Deliver(context.Background(), other, "prod", strings.NewReader(hundred))
		require.NoError(t, err, "another key has its own bucket")

		r2 := newRig()
		_, err = r2.deliver("prod", `{"hello":1}`)
		require.ErrorIs(t, err, ErrInvalid)
		for range 12 {
			_, err = r2.deliver("prod", hundred)
			require.NoError(t, err, "a malformed request took no tokens")
		}
	})
}

func TestRateLimitError_RetryAfterRoundsUp(t *testing.T) {
	require.Equal(t, 1, (&RateLimitError{RetryAfter: time.Millisecond}).RetryAfterSeconds())
	require.Equal(t, 3, (&RateLimitError{RetryAfter: 2100 * time.Millisecond}).RetryAfterSeconds())
}

func TestDeliver_RequestBudgetIsChargedBeforeTheBodyIsRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newRig()
		for i := range 1200 {
			_, err := r.deliver("prod", falcoBody("", ""))
			require.NoError(t, err, "request %d", i)
		}
		body := &countingReader{}
		lookups := r.assets.calls
		_, err := r.svc.Deliver(context.Background(), admin, "prod", body)
		var limited *RateLimitError
		require.ErrorAs(t, err, &limited)
		require.Zero(t, body.reads, "an over-budget key's body is never read")
		require.Equal(t, lookups, r.assets.calls, "and nothing is looked up")

		other := Principal{KeyID: "key-b", Scope: "runtime_events", OwnerRole: "admin"}
		_, err = r.svc.Deliver(context.Background(), other, "prod", strings.NewReader(falcoBody("", "")))
		require.NoError(t, err, "another key has its own request budget")
	})
}

func TestDeliver_IgnoredEventsAreNotChargedToTheEventBudget(t *testing.T) {
	r := newRig()
	exit := `{"process_exit":{"process":{}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`
	thousand := "[" + strings.TrimSuffix(strings.Repeat(exit+",", MaxEvents), ",") + "]"
	for i := range 5 {
		counts, err := r.deliver("prod", thousand)
		require.NoError(t, err, "request %d", i)
		require.Equal(t, Counts{Accepted: MaxEvents, Ignored: MaxEvents}, counts)
	}
	require.Empty(t, r.store.rows)
	hundred := "[" + strings.TrimSuffix(strings.Repeat(falcoBody("", "")+",", 100), ",") + "]"
	for i := range 12 {
		_, err := r.deliver("prod", hundred)
		require.NoError(t, err, "the whole event budget is still there: request %d", i)
	}
}

func TestDeliver_ARefusalFloodWritesAFewAuditRows(t *testing.T) {
	r := newRig()
	for range 1000 {
		_, err := r.deliver("prod", `{"hello":"world"}`)
		require.ErrorIs(t, err, ErrInvalid)
	}
	require.LessOrEqual(t, len(r.audit.rows), 3, "1,000 malformed requests from one key")
	require.NotEmpty(t, r.audit.rows, "but refusals are still audited")

	_, err := r.deliver("nowhere", falcoBody("", ""))
	require.ErrorIs(t, err, ErrClusterNotFound)
	last := r.audit.rows[len(r.audit.rows)-1]
	require.Equal(t, "cluster_not_found", last.details["reason"], "another reason is audited")

	other := Principal{KeyID: "key-b", Scope: "runtime_events", OwnerRole: "admin"}
	before := len(r.audit.rows)
	_, err = r.svc.Deliver(context.Background(), other, "prod", strings.NewReader(`{"hello":"world"}`))
	require.ErrorIs(t, err, ErrInvalid)
	require.Len(t, r.audit.rows, before+1, "another caller is audited")
	require.Equal(t, "key-b", r.audit.rows[before].details["runtime_events_key_id"])
}

func TestDeliver_ClusterNamesAreAnyPrintableText(t *testing.T) {
	r := newRig()
	r.assets.assets["region/prod/cluster"] = asset.Asset{ID: "region/prod/cluster", Type: "k8s_cluster", Region: "region/prod"}
	r.assets.live["region/prod/cluster"] = true
	counts, err := r.deliver("region/prod", falcoBody("", ""))
	require.NoError(t, err)
	require.Equal(t, Counts{Accepted: 1, Matched: 1}, counts)
	require.Equal(t, "region/prod/cluster", r.store.rows[0].AssetID)

	for name, cluster := range map[string]string{
		"empty": "", "newline": "a\nb", "NUL": "a\x00b", "tab": "a\tb", "invalid UTF-8": "a\xffb", "too long": strings.Repeat("a", 254),
	} {
		_, err := r.deliver(cluster, falcoBody("", ""))
		require.ErrorIs(t, err, ErrClusterNotFound, name)
	}
	_, err = r.deliver(strings.Repeat("é", 126), falcoBody("", "")) // 252 bytes
	require.ErrorIs(t, err, ErrClusterNotFound, "a valid name with no cluster asset is the same not-found")
}

// An id is built from request text, so it can be the id of something else: the
// asset found there must be the right type, in this cluster.
func TestDeliver_AnIdThatNamesAnotherClustersAssetIsNotUsed(t *testing.T) {
	t.Run("a namespace that spells another cluster's pod id", func(t *testing.T) {
		r := newRig()
		victim := podAsset("prod/pod/team", "shop", "victim", "", "")
		r.assets.assets[victim.ID], r.assets.live[victim.ID] = victim, true
		require.Equal(t, "prod/pod/team/pod/shop/victim", victim.ID)
		targets, err := r.svc.attach(context.Background(), "prod", "prod/cluster",
			[]Event{{Source: SourceFalco, Namespace: "team/pod/shop", Pod: "victim"}})
		require.NoError(t, err)
		require.Equal(t, []string{""}, targets, "the asset at that id belongs to cluster prod/pod/team")
	})
	t.Run("a pod named cluster against a cluster named like its path", func(t *testing.T) {
		r := newRig()
		pod := podAsset("prod", "a", "cluster", "", "")
		other := asset.Asset{ID: "prod/pod/a/cluster", Type: "k8s_cluster", Region: "prod/pod/a"}
		r.assets.assets[pod.ID], r.assets.live[pod.ID] = pod, true

		_, err := r.deliver("prod/pod/a", falcoBody("", ""))
		require.ErrorIs(t, err, ErrClusterNotFound, "that id holds a pod of cluster prod, not a cluster")

		r.assets.also = append(r.assets.also, other)
		counts, err := r.deliver("prod/pod/a", falcoBody("", ""))
		require.NoError(t, err)
		require.Equal(t, 1, counts.Matched, "with the real cluster asset present it is the cluster")
		counts, err = r.deliver("prod", falcoBody("a", "cluster"))
		require.NoError(t, err)
		require.Equal(t, 1, counts.Matched)
		require.Equal(t, "prod/pod/a/cluster", r.store.rows[1].AssetID, "the pod named cluster of cluster prod")
	})
	t.Run("a pod or workload recording another region", func(t *testing.T) {
		r := newRig()
		pod := r.assets.assets["prod/pod/shop/bare"]
		pod.Region = "staging"
		r.assets.assets[pod.ID] = pod
		wl := r.assets.assets["prod/deployment/shop/web"]
		wl.Region = "staging"
		r.assets.assets[wl.ID] = wl
		counts, err := r.deliver("prod", falcoBody("shop", "bare")+"\n"+tetragonBody("shop", "gone", "web", "Deployment"))
		require.NoError(t, err)
		require.Equal(t, Counts{Accepted: 2, Unmatched: 2}, counts)
	})
	t.Run("an asset of the wrong type at the id", func(t *testing.T) {
		r := newRig()
		wl := r.assets.assets["prod/deployment/shop/web"]
		wl.Type = "k8s_statefulset"
		r.assets.assets[wl.ID] = wl
		counts, err := r.deliver("prod", tetragonBody("shop", "gone", "web", "Deployment"))
		require.NoError(t, err)
		require.Equal(t, 1, counts.Unmatched)
	})
}

func TestDeliver_PodMetadataIsTrustedOnlyFromALivePod(t *testing.T) {
	r := newRig()
	r.assets.assets["prod/deployment/shop/api"] = asset.Asset{ID: "prod/deployment/shop/api", Type: "k8s_deployment", Region: "prod"}
	r.assets.live["prod/deployment/shop/api"] = true
	stale := podAsset("prod", "shop", "api-old-1", "Deployment", "api")
	r.assets.assets[stale.ID] = stale
	r.assets.live[stale.ID] = false

	counts, err := r.deliver("prod", tetragonBody("shop", "api-old-1", "web", "Deployment"))
	require.NoError(t, err)
	require.Equal(t, 1, counts.Matched)
	require.Equal(t, "prod/deployment/shop/web", r.store.rows[0].AssetID,
		"a retained dead pod's stale owner is not used: the sensor's workload is")

	_, err = r.deliver("prod", falcoBody("shop", "api-old-1"))
	require.NoError(t, err)
	require.Empty(t, r.store.rows[1].AssetID, "and with no workload named the event is unmatched")

	r.assets.live[stale.ID] = true
	_, err = r.deliver("prod", tetragonBody("shop", "api-old-1", "web", "Deployment"))
	require.NoError(t, err)
	require.Empty(t, r.store.rows[2].AssetID, "the live pod and the event disagree on its owner")
}

func TestDelayedPodDelivery(t *testing.T) {
	const pod = "web-5d8f7c9b6-x2k4q"
	r := newRig()
	meta := r.assets.assets["prod/pod/shop/"+pod].Metadata
	meta["pod_uid"] = "new"
	for _, body := range []string{tetragonBody("shop", pod, "former", "Deployment"), strings.Replace(tetragonBody("shop", pod, "web", "Deployment"), `"namespace"`, `"uid":"old","namespace"`, 1), strings.Replace(falcoBody("shop", pod), `"k8s.ns.name"`, `"k8s.pod.uid":"old","k8s.ns.name"`, 1)} {
		counts, err := r.deliver("prod", body)
		require.NoError(t, err)
		require.Equal(t, 1, counts.Unmatched)
	}
	meta["pod_created_at"] = "2026-12-08T10:01:00Z"
	counts, err := r.deliver("prod", falcoBody("shop", pod))
	require.NoError(t, err)
	require.Equal(t, 1, counts.Unmatched)
}

func TestOverlengthRuleCannotInheritExpectedIdentity(t *testing.T) {
	r := newRig()
	prefix := strings.Repeat("x", maxRule)
	for _, suffix := range []string{"", "-unexpected"} {
		_, err := r.deliver("prod", strings.Replace(falcoBody("", ""), `"rule":"r"`, `"rule":"`+prefix+suffix+`"`, 1))
		if suffix == "" {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, ErrInvalid)
		}
	}
	require.Len(t, r.store.rows, 1)
}
