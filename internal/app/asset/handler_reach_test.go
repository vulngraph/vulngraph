package asset

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeReach struct {
	reach GraphReach
	err   error
}

func (f fakeReach) InternetReach(context.Context, string) (GraphReach, error) { return f.reach, f.err }

const behindUnreadLB = "a reachable load balancer may forward to it through a target group whose targets were not read or did not resolve to an inventoried instance"

// exposure_tier grades only the asset's own entry point, so an EKS node behind
// a load balancer the graph could not resolve read "exposure: none" alone
// while the graph held its reach as not measured (-2). The single-asset read
// now states reach beside it: not_measured with the engine's reason, never
// absent and never not_reachable.
func TestReadInternetReach(t *testing.T) {
	two := 2
	zero := 0
	for _, tc := range []struct {
		name   string
		reader ReachReader
		want   *InternetReachResponse
	}{
		{"no graph engine wired", nil,
			&InternetReachResponse{State: ReachStateNotMeasured, Reason: reachWhyNoEngine, Summary: "internet reach not measured: " + reachWhyNoEngine}},
		{"behind an unresolved load balancer", fakeReach{reach: GraphReach{Hops: GraphReachUnknown, Reason: behindUnreadLB}},
			&InternetReachResponse{State: ReachStateNotMeasured, Reason: behindUnreadLB, Summary: "internet reach not measured: " + behindUnreadLB}},
		{"unknown with no reason", fakeReach{reach: GraphReach{Hops: GraphReachUnknown}},
			&InternetReachResponse{State: ReachStateNotMeasured, Reason: reachWhyUnknown, Summary: "internet reach not measured: " + reachWhyUnknown}},
		{"out-of-range hops", fakeReach{reach: GraphReach{Hops: -7}},
			&InternetReachResponse{State: ReachStateNotMeasured, Reason: reachWhyUnknown, Summary: "internet reach not measured: " + reachWhyUnknown}},
		{"engine read failed", fakeReach{err: errors.New("graph rpc down")},
			&InternetReachResponse{State: ReachStateNotMeasured, Reason: reachWhyReadFailed, Summary: "internet reach not measured: " + reachWhyReadFailed}},
		{"measured unreachable", fakeReach{reach: GraphReach{Hops: GraphReachNone}},
			&InternetReachResponse{State: ReachStateNotReachable, Summary: "no internet path reaches it in the graph"}},
		{"directly exposed", fakeReach{reach: GraphReach{Hops: 0}},
			&InternetReachResponse{State: ReachStateReachable, Hops: &zero, Summary: "directly reachable from the internet"}},
		{"behind a reached load balancer", fakeReach{reach: GraphReach{Hops: 2}},
			&InternetReachResponse{State: ReachStateReachable, Hops: &two, Summary: "reachable from the internet in 2 hop(s) through the graph"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ReadInternetReach(context.Background(), tc.reader, "i-0example"))
		})
	}
}

// GET /api/assets/{id} serves the reach beside exposure_tier none.
func TestGet_InternetReachBesideExposure(t *testing.T) {
	repo := newFakeRepo()
	repo.addAsset("i-0example")
	get := func(h *Handler) map[string]json.RawMessage {
		req := httptest.NewRequest(http.MethodGet, "/api/assets/i-0example", nil)
		req.SetPathValue("id", "i-0example")
		rec := httptest.NewRecorder()
		h.Get(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var body map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		return body
	}
	body := get(NewHandler(NewService(repo), nil).WithInternetReach(fakeReach{reach: GraphReach{Hops: GraphReachUnknown, Reason: behindUnreadLB}}))
	require.JSONEq(t, `{"state":"not_measured","reason":"`+behindUnreadLB+`","summary":"internet reach not measured: `+behindUnreadLB+`"}`, string(body["internet_reach"]))

	require.JSONEq(t, `{"state":"not_measured","reason":"`+reachWhyNoEngine+`","summary":"internet reach not measured: `+reachWhyNoEngine+`"}`,
		string(get(NewHandler(NewService(repo), nil))["internet_reach"]), "no graph engine wired: unknown, never absent")
}
