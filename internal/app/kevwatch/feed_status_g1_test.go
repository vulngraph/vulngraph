package kevwatch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type statusRepo struct {
	*memRepo
	state RefreshStatus
	err   error
}

func (r *statusRepo) ReadRefreshStatus(context.Context) (RefreshStatus, error) { return r.state, r.err }
func (r *statusRepo) BeginRefresh(context.Context, time.Time) error            { return r.err }
func (r *statusRepo) FinishRefresh(context.Context, time.Time, bool) error     { return r.err }

func TestFeedStatus_UnknownOnFailure(t *testing.T) {
	repo := &statusRepo{memRepo: newMemRepo(), state: RefreshStatus{Reason: "kev_catalog_not_fetched"}}
	svc := NewService(repo)
	require.Equal(t, "kev_state_not_wired", svc.FeedStatus(context.Background()).Reason)
	svc.WithFeedEnabled(false)
	require.Equal(t, "kev_feed_disabled", svc.FeedStatus(context.Background()).Reason)
	svc.WithFeedEnabled(true)
	require.Equal(t, "kev_catalog_not_fetched", svc.FeedStatus(context.Background()).Reason)
	repo.state = RefreshStatus{Reason: "kev_refresh_incomplete"}
	require.False(t, svc.FeedStatus(context.Background()).Known)
	now := time.Now()
	repo.state = RefreshStatus{Known: true, RefreshedAt: &now}
	require.True(t, svc.FeedStatus(context.Background()).Known)
	known, reason, refreshedAt := svc.KEVKnown(context.Background())
	require.False(t, known)
	require.Equal(t, "kev_coverage_unmeasured", reason)
	require.Equal(t, &now, refreshedAt)
	repo.err = errors.New("database down")
	require.Equal(t, "kev_state_unread", svc.FeedStatus(context.Background()).Reason)
	known, reason, refreshedAt = svc.KEVKnown(context.Background())
	require.False(t, known)
	require.Equal(t, "kev_state_unread", reason)
	require.Nil(t, refreshedAt)
}

func TestAdditionsHandler_FeedStatus(t *testing.T) {
	repo := &statusRepo{memRepo: newMemRepo(), state: RefreshStatus{Reason: "kev_refresh_incomplete"}}
	svc := NewService(repo).WithFeedEnabled(true)
	rec := httptest.NewRecorder()
	NewHandler(svc).Additions(rec, httptest.NewRequest(http.MethodGet, "/api/kev/additions", nil))
	var got AdditionsResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.False(t, got.KEVKnown)
	require.Equal(t, "kev_refresh_incomplete", got.KEVUnknownReason)
	require.Nil(t, got.KEVRefreshedAt)
}
