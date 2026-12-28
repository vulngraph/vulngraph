package runtimeevent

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

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeReads struct {
	sums     []RuleSummary
	more     bool
	known    bool
	markID   string
	err      error
	gotID    string
	gotCtx   string
	unmatchN int
}

func (f *fakeReads) ForAssetID(_ context.Context, id string) (SummaryPage, error) {
	f.gotID = id
	return SummaryPage{Rules: f.sums, More: f.more, ExpectationsKnown: f.known, MarkAssetID: f.markID}, f.err
}

func (f *fakeReads) Unmatched(_ context.Context, cluster string) (SummaryPage, error) {
	f.gotCtx = cluster
	f.unmatchN++
	return SummaryPage{Rules: f.sums, More: f.more}, f.err
}

func getRead(h *Handler, path string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/assets/{id}/runtime-events", h.GetAsset)
	mux.HandleFunc("GET /api/runtime-events/unmatched", h.GetUnmatched)
	req := httptest.NewRequestWithContext(sessionCtx("viewer"), http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func oneSummary() []RuleSummary {
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	return []RuleSummary{{
		Source: SourceTetragon, Rule: "process_exec", FirstSeen: at.Add(-time.Hour), LastSeen: at, ActiveHours: 2,
		ActiveHourStarts: []time.Time{at.Add(-time.Hour), at},
		Latest:           Event{Namespace: "shop", Pod: "web-1", Binary: "/bin/sh", Args: "-c id"},
	}}
}

func TestGetAsset_Shape(t *testing.T) {
	reads := &fakeReads{sums: oneSummary()}
	rec := getRead(NewHandler(nil, reads), "/api/assets/prod%2Fdeployment%2Fshop%2Fweb/runtime-events")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "prod/deployment/shop/web", reads.gotID)
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "prod/deployment/shop/web", got["asset_id"])
	require.Equal(t, 7.0, got["window_days"])
	events := got["events"].([]any)
	require.Len(t, events, 1)
	ev := events[0].(map[string]any)
	require.Equal(t, "tetragon", ev["source"])
	require.Equal(t, "process_exec", ev["rule"])
	require.NotContains(t, ev, "severity", "a sensor that states none shows none")
	require.Equal(t, 2.0, ev["active_hours"])
	require.Equal(t, 1.0, ev["active_days"])
	require.NotContains(t, ev, "expected", "no mark, no expected object")
	require.Equal(t, []any{"2026-12-08T09:00:00Z", "2026-12-08T10:00:00Z"}, ev["active_hour_starts"])
	require.Equal(t, "2026-12-08T10:00:00Z", ev["last_seen"])
	require.Equal(t, "-c id", ev["latest"].(map[string]any)["args"])
	require.Equal(t, false, got["has_more"])
}

func TestGetAsset_SensorCoverageUnknown(t *testing.T) {
	var got AssetEventsResponse
	rec := getRead(NewHandler(nil, &fakeReads{}), "/api/assets/x/runtime-events")
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.False(t, got.CoverageKnown)
	require.Equal(t, "sensor_coverage_unmeasured", got.CoverageUnknownReason)
}

func TestGetAsset_ExpectedMarkIsShown(t *testing.T) {
	sums := oneSummary()
	at := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)
	sums[0].Expected = &Expectation{
		AssetID: "prod/deployment/shop/web", Revision: "11111111-1111-4111-8111-111111111111", Status: StatusConfirmed, Reason: "release job", SetBy: "a@x.example", AuthorKind: AuthorPerson,
		SetAt: at, ExpiresAt: at.Add(24 * time.Hour), Lapsed: true,
	}
	rec := getRead(NewHandler(nil, &fakeReads{sums: sums, known: true, markID: "prod/deployment/shop/web"}), "/api/assets/prod%2Fpod%2Fshop%2Fweb-1/runtime-events")
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, true, got["expectations_known"])
	require.Equal(t, "prod/deployment/shop/web", got["mark_asset_id"], "where a new mark from this page is written")
	exp := got["events"].([]any)[0].(map[string]any)["expected"].(map[string]any)
	require.Equal(t, map[string]any{
		"status": "confirmed", "reason": "release job", "set_by": "a@x.example", "author_kind": "person",
		"asset_id": "prod/deployment/shop/web", "revision": "11111111-1111-4111-8111-111111111111",
		"set_at": "2026-12-08T09:00:00Z", "expires_at": "2026-12-09T09:00:00Z", "expired": true,
	}, exp)
}

func TestReads_HasMoreIsPassedThrough(t *testing.T) {
	reads := &fakeReads{sums: oneSummary(), more: true}
	h := NewHandler(nil, reads)
	var asset AssetEventsResponse
	require.NoError(t, json.Unmarshal(getRead(h, "/api/assets/x/runtime-events").Body.Bytes(), &asset))
	require.True(t, asset.HasMore)
	var unmatched UnmatchedResponse
	require.NoError(t, json.Unmarshal(getRead(h, "/api/runtime-events/unmatched?cluster=prod").Body.Bytes(), &unmatched))
	require.True(t, unmatched.HasMore)
}

func TestGetAsset_NoEventsIsAnEmptyList(t *testing.T) {
	rec := getRead(NewHandler(nil, &fakeReads{}), "/api/assets/x/runtime-events")
	require.Equal(t, http.StatusOK, rec.Code)
	require.JSONEq(t, `{"asset_id":"x","window_days":7,"events":[],"coverage_known":false,"coverage_unknown_reason":"sensor_coverage_unmeasured","has_more":false,"expectations_known":false,"mark_asset_id":""}`, rec.Body.String())
}

func TestGetAsset_Failures(t *testing.T) {
	notFound := getRead(NewHandler(nil, &fakeReads{err: fmt.Errorf("ForAssetID: %w", asset.ErrNotFound)}), "/api/assets/nope/runtime-events")
	require.Equal(t, http.StatusNotFound, notFound.Code)

	broken := getRead(NewHandler(nil, &fakeReads{err: errors.New("clickhouse down: secret-dsn")}), "/api/assets/x/runtime-events")
	require.Equal(t, http.StatusInternalServerError, broken.Code, "a failed read is never an empty 200")
	require.NotContains(t, broken.Body.String(), "secret-dsn")
	require.NotContains(t, broken.Body.String(), `"events"`)
}

func TestGetUnmatched(t *testing.T) {
	reads := &fakeReads{sums: oneSummary()}
	h := NewHandler(nil, reads)
	rec := getRead(h, "/api/runtime-events/unmatched?cluster=prod")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "prod", reads.gotCtx)
	var got UnmatchedResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, "prod", got.Cluster)
	require.Equal(t, 7, got.WindowDays)
	require.Len(t, got.Events, 1)

	for _, path := range []string{
		"/api/runtime-events/unmatched",
		"/api/runtime-events/unmatched?cluster=",
		"/api/runtime-events/unmatched?cluster=a%0Ab",
		"/api/runtime-events/unmatched?cluster=a%00b",
		"/api/runtime-events/unmatched?cluster=" + strings.Repeat("a", 254),
	} {
		require.Equal(t, http.StatusBadRequest, getRead(h, path).Code, path)
	}
	require.Equal(t, 1, reads.unmatchN, "a bad cluster never reaches the store")

	slash := getRead(h, "/api/runtime-events/unmatched?cluster=region%2Fprod")
	require.Equal(t, http.StatusOK, slash.Code, "a cluster name may contain a slash")
	require.Equal(t, "region/prod", reads.gotCtx)

	reads.err = errors.New("down")
	require.Equal(t, http.StatusInternalServerError, getRead(h, "/api/runtime-events/unmatched?cluster=prod").Code)
}
