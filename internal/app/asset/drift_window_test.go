package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// pagedDriftRepo serves a fixed feed in pages of q.Limit, narrowed to q.Kind,
// as ReadDrift does. failAt fails the read of that page number;
// contextFailed marks every read's context as unread; stuck returns a page
// whose Next never moves on.
type pagedDriftRepo struct {
	feed          []DriftEvent
	reads         atomic.Int32
	failAt        int
	contextFailed bool
	stuck         bool
	gate          chan struct{}
}

func (r *pagedDriftRepo) ReadDrift(_ context.Context, q DriftQuery) (DriftRead, error) {
	n := int(r.reads.Add(1))
	if r.gate != nil {
		<-r.gate
	}
	if r.failAt == n {
		return DriftRead{}, errors.New("clickhouse down")
	}
	var feed []DriftEvent
	for _, e := range r.feed {
		if q.Kind == "" || e.Kind == q.Kind {
			feed = append(feed, e)
		}
	}
	start := 0
	if !q.After.IsZero() {
		for start < len(feed) && keyOf(feed[start]) != q.After {
			start++
		}
		start++
	}
	end := min(start+q.Limit, len(feed))
	if start > end {
		start = end
	}
	read := DriftRead{Events: feed[start:end], ContextFailed: r.contextFailed}
	if end < len(feed) {
		read.Truncated, read.Next = true, keyOf(feed[end-1])
		if r.stuck && !q.After.IsZero() {
			read.Next = q.After
		}
	}
	return read, nil
}

func (r *pagedDriftRepo) ReadPGDrift(context.Context, pgDriftPool, DriftQuery) (DriftRead, error) {
	return DriftRead{}, errors.New("not wired")
}

func feedOf(kind DriftKind, n int) []DriftEvent {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	out := make([]DriftEvent, n)
	for i := range out {
		out[i] = driftEv(kind, "ebs_volume", fmt.Sprintf("vol-%s-%06d", kind, i), t0.Add(-time.Duration(i)*time.Second))
	}
	return out
}

func TestDriftSourceWindow_ReadsEveryPageAndCaches(t *testing.T) {
	feed := feedOf(DriftKindNewAsset, driftWindowPage*2+5)
	// The same asset read by a second connector is one change.
	feed = append(feed, feed[0])
	repo := &pagedDriftRepo{feed: feed}
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	src := &DriftSource{repo: repo, now: func() time.Time { return now }}

	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.True(t, w.Complete)
	require.Len(t, w.Events, driftWindowPage*2+5)
	reads := repo.reads.Load()

	// 50m rounds up to the 1h preset, so it is the same cached window.
	_, err = src.Window(context.Background(), 50*time.Minute)
	require.NoError(t, err)
	require.Equal(t, reads, repo.reads.Load(), "a second read of the preset within the TTL is served from the cache")

	now = now.Add(driftWindowTTL)
	_, err = src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Equal(t, 2*reads, repo.reads.Load(), "an expired entry is read again")
}

func TestSnapDriftSince(t *testing.T) {
	for in, want := range map[time.Duration]time.Duration{
		time.Minute: time.Hour, time.Hour: time.Hour, 5 * time.Hour: 6 * time.Hour, 25 * time.Hour: 72 * time.Hour,
		100 * time.Hour: 168 * time.Hour, 200 * time.Hour: 720 * time.Hour, 9999 * time.Hour: 720 * time.Hour,
	} {
		require.Equal(t, want, SnapDriftSince(in), in.String())
	}
}

func TestDriftSourceWindow_CeilingMarksIncomplete(t *testing.T) {
	src := &DriftSource{repo: &pagedDriftRepo{feed: feedOf(DriftKindNewAsset, DriftWindowCeiling+1)}}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.False(t, w.Complete, "a window over the ceiling never reads as complete")
	require.Len(t, w.Events, DriftWindowCeiling)
}

func TestDriftSourceWindow_ExactlyTheCeilingIsComplete(t *testing.T) {
	src := &DriftSource{repo: &pagedDriftRepo{feed: feedOf(DriftKindNewAsset, DriftWindowCeiling)}}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.True(t, w.Complete)
}

// A burst of first sightings past the ceiling fills only its own read: every
// new exposure and change is still in the window.
func TestDriftSourceWindow_CappedFirstSightingsKeepExposures(t *testing.T) {
	feed := append(feedOf(DriftKindNewAsset, DriftWindowCeiling+10), feedOf(DriftKindNewExposure, 3)...)
	feed = append(feed, feedOf(DriftKindChanged, 2)...)
	src := &DriftSource{repo: &pagedDriftRepo{feed: feed}}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.False(t, w.Complete)
	n := map[DriftKind]int{}
	for _, e := range w.Events {
		n[e.Kind]++
	}
	require.Equal(t, map[DriftKind]int{DriftKindNewAsset: DriftWindowCeiling, DriftKindNewExposure: 3, DriftKindChanged: 2}, n)
}

func TestDriftSourceWindow_FailedPageFailsAndIsNotCached(t *testing.T) {
	repo := &pagedDriftRepo{feed: feedOf(DriftKindNewAsset, driftWindowPage+5), failAt: 5}
	src := &DriftSource{repo: repo}
	_, err := src.Window(context.Background(), time.Hour)
	require.Error(t, err, "a failed page is an error, never a short window")

	repo.failAt = 0
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Len(t, w.Events, driftWindowPage+5, "the failure was not cached")
}

// A failed ClickHouse context read leaves account, type and region blank:
// counted, they would read as changes of no account (and as none at all for
// an account-limited caller), so the window is refused.
func TestDriftSourceWindow_UnreadContextIsNotAWindow(t *testing.T) {
	src := &DriftSource{repo: &pagedDriftRepo{feed: feedOf(DriftKindNewAsset, 3), contextFailed: true}}
	_, err := src.Window(context.Background(), time.Hour)
	require.ErrorIs(t, err, ErrDriftContextUnread)
}

func TestDriftSourceWindow_NoProgressIsIncomplete(t *testing.T) {
	src := &DriftSource{repo: &pagedDriftRepo{feed: feedOf(DriftKindNewAsset, driftWindowPage*3), stuck: true}}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.False(t, w.Complete, "a read that stopped making progress left changes unread")
}

func TestDriftSourceWindow_ConcurrentReadersShareOneRead(t *testing.T) {
	repo := &pagedDriftRepo{feed: feedOf(DriftKindNewAsset, 3), gate: make(chan struct{})}
	src := &DriftSource{repo: repo}
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := src.Window(context.Background(), time.Hour)
			require.NoError(t, err)
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(repo.gate)
	wg.Wait()
	require.EqualValues(t, len(driftWindowKinds), repo.reads.Load(), "one read per kind, shared by every caller")
}

// fakeDriftWindow and fakeMuteStore back the view service in tests.
type fakeDriftWindow struct {
	w   DriftWindow
	err error
}

func (f fakeDriftWindow) Window(context.Context, time.Duration) (DriftWindow, error) {
	return f.w, f.err
}

type fakeMuteStore struct {
	mutes   []DriftMute
	listErr error
	created []DriftMute
}

func (f *fakeMuteStore) ListDriftMutes(context.Context) ([]DriftMute, error) {
	return f.mutes, f.listErr
}

func (f *fakeMuteStore) CreateDriftMute(_ context.Context, m DriftMute, maxActive int) (DriftMute, error) {
	active := 0
	for _, x := range f.mutes {
		if x.Active(time.Now()) {
			active++
		}
	}
	if active >= maxActive {
		return DriftMute{}, ErrDriftMuteLimit
	}
	f.created = append(f.created, m)
	m.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", len(f.mutes)+1)
	f.mutes = append(f.mutes, m)
	return m, nil
}

func (f *fakeMuteStore) DeleteDriftMute(_ context.Context, id string) error {
	for i, m := range f.mutes {
		if m.ID == id {
			f.mutes = append(f.mutes[:i], f.mutes[i+1:]...)
			return nil
		}
	}
	return ErrDriftMuteNotFound
}

func TestDriftViewService_UnreadMutesFailTheView(t *testing.T) {
	svc := NewDriftViewService(fakeDriftWindow{w: viewWindow()}, &fakeMuteStore{listErr: errors.New("pg down")})
	_, err := svc.View(context.Background(), DriftViewQuery{})
	require.Error(t, err, "a view that cannot read its mutes would say nothing is hidden")
}

func TestDriftViewService_CreateMute(t *testing.T) {
	store := &fakeMuteStore{}
	svc := NewDriftViewService(fakeDriftWindow{}, store)
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }
	m, err := svc.CreateMute(context.Background(), DriftMute{ID: "forged", AssetType: "ebs_volume", CreatedBy: "forged"}, "admin@acme.test", false)
	require.NoError(t, err)
	require.Equal(t, "admin@acme.test", m.CreatedBy)
	require.Empty(t, store.created[0].ID, "the store assigns the id")
	require.Equal(t, now.Add(DefaultDriftMuteLifetime), m.ExpiresAt, "a mute without an expiry gets the default, never none")

	// Expired rules do not count against the cap.
	expired := make([]DriftMute, MaxDriftMutes)
	for i := range expired {
		expired[i].ExpiresAt = now.Add(-time.Hour)
	}
	store.mutes = expired
	_, err = svc.CreateMute(context.Background(), DriftMute{AssetType: "ebs_volume"}, "a", false)
	require.NoError(t, err)

	_, err = svc.CreateMute(context.Background(), DriftMute{AssetType: "ec2_instance", Kind: DriftKindNewExposure, AccountID: "111111111111"}, "a", false)
	require.ErrorIs(t, err, ErrDriftMuteUnconfirmed)
}

func TestDriftViewService_PreviewMute(t *testing.T) {
	svc := NewDriftViewService(fakeDriftWindow{w: viewWindow()}, &fakeMuteStore{})
	p, err := svc.PreviewMute(context.Background(), 24*time.Hour, DriftMute{AssetType: "ebs_volume", NameMask: "vol-#"}, nil)
	require.NoError(t, err)
	require.Equal(t, 30, p.Matches)
	p, err = svc.PreviewMute(context.Background(), 24*time.Hour, DriftMute{AssetType: "ec2_instance"}, func(a string) bool { return a == "111111111111" })
	require.NoError(t, err)
	require.Equal(t, 0, p.Matches, "the nodes are another account's, and a mute without kind never hides the exposure")
	_, err = svc.PreviewMute(context.Background(), 24*time.Hour, DriftMute{}, nil)
	require.ErrorIs(t, err, ErrDriftMuteInvalid)
}

func driftViewHandler(store *fakeMuteStore) *DriftHandler {
	return NewDriftHandler(nil, NewDriftViewService(fakeDriftWindow{w: viewWindow()}, store)).
		WithActor(func(ctx context.Context) string { s, _ := ctx.Value(actorKey{}).(string); return s })
}

func TestDriftHandlerView(t *testing.T) {
	h := driftViewHandler(&fakeMuteStore{mutes: []DriftMute{{ID: "m1", AssetType: "ebs_volume", ExpiresAt: time.Now().Add(time.Hour)}}})
	rec := httptest.NewRecorder()
	h.View(rec, httptest.NewRequest(http.MethodGet, "/api/drift/view?since=24h&type=ebs_volume,ec2_instance&limit=10", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var out DriftViewResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.True(t, out.Complete)
	require.Equal(t, 21, out.Total, "20 nodes and the exposed bastion; the volumes are hidden")
	require.Equal(t, 30, out.Hidden)
	require.Equal(t, DriftWindowCeiling, out.WindowCeiling)
	require.Equal(t, []DriftMuteHitResponse{{ID: "m1", Hidden: 30}}, out.MuteHits)
	require.NotNil(t, out.Events, "an empty list is [], never null")
	require.Len(t, out.Groups, 2)
	require.Equal(t, "bastion", out.Groups[0].Pattern, "the exposure sorts first")
	require.Equal(t, "ip-#.us-east-#.compute.internal", out.Groups[1].Pattern)
	require.Equal(t, 20, out.Groups[1].Count)

	for _, bad := range []string{"since=7d", "kind=exposed", "limit=0", "limit=501", "offset=-1", "group=!!"} {
		rec := httptest.NewRecorder()
		h.View(rec, httptest.NewRequest(http.MethodGet, "/api/drift/view?"+bad, nil))
		require.Equal(t, http.StatusBadRequest, rec.Code, bad)
	}

	rec = httptest.NewRecorder()
	h.PreviewMute(rec, httptest.NewRequest(http.MethodGet, "/api/drift/mutes/preview?asset_type=ebs_volume&name_mask=vol-%23", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.JSONEq(t, `{"since":"24h","complete":true,"matches":30}`, rec.Body.String())
	rec = httptest.NewRecorder()
	h.PreviewMute(rec, httptest.NewRequest(http.MethodGet, "/api/drift/mutes/preview", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// The facets report a change with no value for a dimension (a GitHub
// change's account) as "", which a comma-separated list cannot carry; the
// filter value (none) selects it, alone or beside real values.
func TestParseDriftViewQuery_NoneSelectsTheEmptyValue(t *testing.T) {
	q, err := ParseDriftViewQuery(url.Values{"account": {"(none), 111111111111,,"}, "region": {"(none)"}})
	require.NoError(t, err)
	require.Equal(t, []string{"", "111111111111"}, q.Accounts)
	require.Equal(t, []string{""}, q.Regions)

	w := DriftWindow{Complete: true, Events: []DriftEvent{
		{Kind: DriftKindNewAsset, AssetID: "pkg-1", AssetType: "package", Provider: "github"},
		{Kind: DriftKindNewAsset, AssetID: "i-1", AssetType: "ec2_instance", Provider: "aws", AccountID: "222222222222"},
	}}
	q, err = ParseDriftViewQuery(url.Values{"account": {"(none)"}})
	require.NoError(t, err)
	v := buildDriftView(w, nil, q, viewNow)
	require.Equal(t, 1, v.Total)
	require.Equal(t, 1, facetCount(v.Accounts, ""), "the facet still reports the empty value as the empty string")
}

func TestDriftHandlerMutes(t *testing.T) {
	store := &fakeMuteStore{}
	h := driftViewHandler(store)
	admin := context.WithValue(context.Background(), actorKey{}, "admin@acme.test")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/drift/mutes", strings.NewReader(`{"asset_type":"iam_role","name_glob":"acme-*-Role","account_id":"111111111111","created_by":"forged"}`))
	h.CreateMute(rec, req.WithContext(admin))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created DriftMuteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.Equal(t, "admin@acme.test", created.CreatedBy, "the author comes from the session")
	require.WithinDuration(t, time.Now().Add(DefaultDriftMuteLifetime), created.ExpiresAt, time.Minute)

	for _, body := range []string{
		`{}`, `not json`, `{"asset_type":"x","kind":"bogus"}`,
		`{"asset_type":"x","expires_at":"2099-01-01T00:00:00Z"}`,
		`{"asset_type":"ec2_instance","kind":"new_exposure","account_id":"111111111111"}`,
		`{"asset_type":"ec2_instance","kind":"new_exposure","confirm_exposure":true}`,
	} {
		rec := httptest.NewRecorder()
		h.CreateMute(rec, httptest.NewRequest(http.MethodPost, "/api/drift/mutes", strings.NewReader(body)).WithContext(admin))
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
	}

	rec = httptest.NewRecorder()
	h.ListMutes(rec, httptest.NewRequest(http.MethodGet, "/api/drift/mutes", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var list DriftMuteListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list.Mutes, 1)

	del := func(id string) int {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodDelete, "/api/drift/mutes/"+id, nil)
		r.SetPathValue("id", id)
		h.DeleteMute(rec, r)
		return rec.Code
	}
	require.Equal(t, http.StatusNoContent, del(created.ID))
	require.Equal(t, http.StatusNotFound, del(created.ID))
}

// The cache never holds more than driftCacheEvents changes beyond the newest
// window: older windows go first.
func TestDriftSourceStore_CapsHeldEvents(t *testing.T) {
	src := &DriftSource{}
	t0 := time.Now()
	big := make([]DriftEvent, DriftWindowCeiling)
	for i, since := range []time.Duration{time.Hour, 6 * time.Hour, 24 * time.Hour} {
		src.store(DriftWindow{Since: since, Events: big, ReadAt: t0.Add(time.Duration(i) * time.Second)})
	}
	held := 0
	for _, w := range src.windows {
		held += len(w.Events)
	}
	require.LessOrEqual(t, held, driftCacheEvents)
	_, ok := src.windows[24*time.Hour]
	require.True(t, ok, "the newest window stays")
	_, ok = src.windows[time.Hour]
	require.False(t, ok, "the oldest goes first")
}

// A window larger than the whole cache is served once and never stored, so
// the cap is a hard bound.
func TestDriftSourceStore_OversizedWindowIsNotCached(t *testing.T) {
	src := &DriftSource{}
	src.store(DriftWindow{Since: time.Hour, Events: make([]DriftEvent, 10), ReadAt: time.Now()})
	src.store(DriftWindow{Since: 24 * time.Hour, Events: make([]DriftEvent, driftCacheEvents+1), ReadAt: time.Now()})
	_, cached := src.windows[24*time.Hour]
	require.False(t, cached)
	_, kept := src.windows[time.Hour]
	require.True(t, kept, "storing nothing evicts nothing")

	feed := append(feedOf(DriftKindNewAsset, DriftWindowCeiling), feedOf(DriftKindChanged, DriftWindowCeiling)...)
	feed = append(feed, feedOf(DriftKindNewExposure, 5)...)
	repo := &pagedDriftRepo{feed: feed}
	src = &DriftSource{repo: repo}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Len(t, w.Events, 2*DriftWindowCeiling+5, "an oversized window is still served")
	reads := repo.reads.Load()
	_, err = src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Equal(t, 2*reads, repo.reads.Load(), "and read again next time, never held")
}

// actorKey carries the signed-in person in handler tests.
type actorKey struct{}
