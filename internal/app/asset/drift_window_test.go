package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// pagedDriftRepo serves a fixed feed in pages of q.Limit, as ReadDrift does.
type pagedDriftRepo struct {
	feed  []DriftEvent
	reads int
}

func (r *pagedDriftRepo) ReadDrift(_ context.Context, q DriftQuery) (DriftRead, error) {
	r.reads++
	start := 0
	if !q.After.IsZero() {
		for start < len(r.feed) && keyOf(r.feed[start]) != q.After {
			start++
		}
		start++
	}
	end := min(start+q.Limit, len(r.feed))
	read := DriftRead{Events: r.feed[start:end]}
	if end < len(r.feed) {
		read.Truncated, read.Next = true, keyOf(r.feed[end-1])
	}
	return read, nil
}

func (r *pagedDriftRepo) ReadPGDrift(context.Context, pgDriftPool, DriftQuery) (DriftRead, error) {
	return DriftRead{}, errors.New("not wired")
}

func feedOf(n int) []DriftEvent {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	out := make([]DriftEvent, n)
	for i := range out {
		out[i] = driftEv(DriftKindNewAsset, "ebs_volume", fmt.Sprintf("vol-%06d", i), t0.Add(-time.Duration(i)*time.Second))
	}
	return out
}

func TestDriftSourceWindow_ReadsEveryPageAndCaches(t *testing.T) {
	feed := feedOf(driftWindowPage*2 + 5)
	// The same asset read by a second connector is one change.
	feed = append(feed, feed[0])
	repo := &pagedDriftRepo{feed: feed}
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	src := &DriftSource{repo: repo, now: func() time.Time { return now }}

	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.True(t, w.Complete)
	require.Len(t, w.Events, driftWindowPage*2+5)
	require.Equal(t, 3, repo.reads)

	_, err = src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Equal(t, 3, repo.reads, "a second read within the TTL is served from the cache")

	now = now.Add(driftWindowTTL)
	_, err = src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.Equal(t, 6, repo.reads, "an expired entry is read again")
}

func TestDriftSourceWindow_CeilingMarksIncomplete(t *testing.T) {
	src := &DriftSource{repo: &pagedDriftRepo{feed: feedOf(DriftWindowCeiling + 1)}}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.False(t, w.Complete, "a window over the ceiling never reads as complete")
	require.Len(t, w.Events, DriftWindowCeiling)
}

func TestDriftSourceWindow_ExactlyTheCeilingIsComplete(t *testing.T) {
	src := &DriftSource{repo: &pagedDriftRepo{feed: feedOf(DriftWindowCeiling)}}
	w, err := src.Window(context.Background(), time.Hour)
	require.NoError(t, err)
	require.True(t, w.Complete)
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
func (f *fakeMuteStore) CountDriftMutes(context.Context) (int, error) { return len(f.mutes), nil }
func (f *fakeMuteStore) CreateDriftMute(_ context.Context, m DriftMute) (DriftMute, error) {
	f.created = append(f.created, m)
	m.ID = "00000000-0000-0000-0000-000000000001"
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

func TestDriftViewService_CreateMuteStampsTheAuthorAndCaps(t *testing.T) {
	store := &fakeMuteStore{}
	svc := NewDriftViewService(fakeDriftWindow{}, store)
	m, err := svc.CreateMute(context.Background(), DriftMute{ID: "forged", AssetType: "ebs_volume", CreatedBy: "forged"}, "admin@acme.test")
	require.NoError(t, err)
	require.Equal(t, "admin@acme.test", m.CreatedBy)
	require.Empty(t, store.created[0].ID, "the store assigns the id")

	store.mutes = make([]DriftMute, MaxDriftMutes)
	_, err = svc.CreateMute(context.Background(), DriftMute{AssetType: "ebs_volume"}, "a")
	require.ErrorIs(t, err, ErrDriftMuteLimit)
}

func driftViewHandler(store *fakeMuteStore) *DriftHandler {
	return NewDriftHandler(nil, NewDriftViewService(fakeDriftWindow{w: viewWindow()}, store))
}

func TestDriftHandlerView(t *testing.T) {
	h := driftViewHandler(&fakeMuteStore{mutes: []DriftMute{{ID: "m1", AssetType: "ebs_volume"}}})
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
	require.Equal(t, "ip-*.us-east-*.compute.internal", out.Groups[1].Pattern)
	require.Equal(t, 20, out.Groups[1].Count)

	for _, bad := range []string{"since=7d", "kind=exposed", "limit=0", "limit=501", "offset=-1", "group=!!"} {
		rec := httptest.NewRecorder()
		h.View(rec, httptest.NewRequest(http.MethodGet, "/api/drift/view?"+bad, nil))
		require.Equal(t, http.StatusBadRequest, rec.Code, bad)
	}
}

func TestDriftHandlerMutes(t *testing.T) {
	store := &fakeMuteStore{}
	h := driftViewHandler(store)
	admin := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "admin@acme.test", Role: auth.RoleAdmin})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/drift/mutes", strings.NewReader(`{"asset_type":"iam_role","name_pattern":"acme-*-Role","account_id":"111111111111","created_by":"forged"}`))
	h.CreateMute(rec, req.WithContext(admin))
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	var created DriftMuteResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &created))
	require.Equal(t, "admin@acme.test", created.CreatedBy, "the author comes from the session")
	require.Nil(t, created.ExpiresAt)
	require.False(t, created.Expired)

	for _, body := range []string{`{}`, `not json`, `{"asset_type":"x","kind":"bogus"}`} {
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
