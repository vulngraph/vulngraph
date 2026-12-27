package graphstore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func postLane(t *testing.T, h *Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec
}

func problemDetail(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var p struct {
		Detail string `json:"detail"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p))
	return p.Detail
}

// A request past the lane's bounds is refused whole, before it reaches the
// graph: the handler has no service.
func TestEnrichContext_RefusesUnboundedRequests(t *testing.T) {
	ids := make([]string, EnrichContextMaxIDs+1)
	for i := range ids {
		ids[i] = fmt.Sprintf("%q", fmt.Sprint("id-", i))
	}
	repos := make([]string, EnrichContextMaxRepoIDs+1)
	for i := range repos {
		repos[i] = `"r"`
	}
	sets := make([]string, EnrichContextMaxRepoSets+1)
	for i := range sets {
		sets[i] = `["r"]`
	}
	for name, body := range map[string]string{
		"empty":         `{}`,
		"too many ids":  `{"ids":[` + strings.Join(ids, ",") + `]}`,
		"empty id":      `{"ids":[""]}`,
		"long id":       `{"ids":["` + strings.Repeat("x", EnrichContextMaxIDBytes+1) + `"]}`,
		"deep":          `{"ids":["a"],"blast_depth":6}`,
		"too many sets": `{"repo_sets":[` + strings.Join(sets, ",") + `]}`,
		"large set":     `{"repo_sets":[[` + strings.Join(repos, ",") + `]]}`,
		"not json":      `{`,
	} {
		rec := postLane(t, NewHandler(nil), "/internal/graph/enrich-context", body)
		require.Equal(t, http.StatusBadRequest, rec.Code, name)
	}
	rec := postLane(t, NewHandler(nil), "/internal/graph/enrich-context", `{"ids":["`+strings.Repeat("x", int(enrichContextMaxBody))+`"]}`)
	require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	rec = postLane(t, NewHandler(nil), "/internal/graph/blast-walk", `{"seed_id":""}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

// A full lane answers 503 at once with its own detail, so the caller falls
// back without waiting and can count it apart from a graph not ready.
func TestEnrichContext_FullLaneIsUnavailableAtOnce(t *testing.T) {
	h := NewHandler(nil)
	for range enrichLaneSlots {
		h.enrichLane <- struct{}{}
	}
	for path, body := range map[string]string{
		"/internal/graph/enrich-context": `{"ids":["a"]}`,
		"/internal/graph/blast-walk":     `{"seed_id":"a"}`,
	} {
		rec := postLane(t, h, path, body)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, path)
		require.Equal(t, EnrichLaneFullMessage, problemDetail(t, rec), path)
	}
}

// An engine with no graph answers 503 not ready, never an empty page.
func TestEnrichContext_NotReadyIsUnavailable(t *testing.T) {
	svc, err := Open(64, 0, "")
	require.NoError(t, err)
	defer svc.Close()
	rec := postLane(t, NewHandler(svc), "/internal/graph/enrich-context", `{"ids":["a"]}`)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	require.NotEqual(t, EnrichLaneFullMessage, problemDetail(t, rec))
}

// A request pinned to another engine process or another generation is
// refused with 409, never answered from the graph now served.
func TestEnrichContext_PinMismatchIsConflict(t *testing.T) {
	svc := openSeededGraph(t)
	require.True(t, svc.Ready())
	h := NewHandler(svc)
	rec := postLane(t, h, "/internal/graph/enrich-context", `{"ids":["a"]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp EnrichContextResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Equal(t, h.engine, resp.Engine)
	gen, _ := svc.SignalGeneration()
	require.Equal(t, gen, resp.Generation)

	// A sibling replica's pin says so, apart from a graph that moved: the
	// caller asks again rather than falling back for a rebuild that did not
	// happen.
	for name, tc := range map[string]struct {
		pin       EnrichContextPin
		otherRepl bool
	}{
		"other engine":     {EnrichContextPin{Engine: "other", Generation: gen}, true},
		"other generation": {EnrichContextPin{Engine: h.engine, Generation: gen + 1}, false},
	} {
		body, _ := json.Marshal(EnrichContextRequest{IDs: []string{"a"}, Pin: &tc.pin})
		rec := postLane(t, h, "/internal/graph/enrich-context", string(body))
		require.Equal(t, http.StatusConflict, rec.Code, name)
		require.Equal(t, tc.otherRepl, problemDetail(t, rec) == EnrichOtherEngineMessage, name)
	}
	body, _ := json.Marshal(EnrichContextRequest{IDs: []string{"a"}, Pin: &resp.EnrichContextPin})
	rec = postLane(t, h, "/internal/graph/enrich-context", string(body))
	require.Equal(t, http.StatusOK, rec.Code, "the same graph answers a pinned read")
}

// The asset page asks for reach only. A blast walk per page view took the
// enrich lane's time from enrichment, so a signals-only request walks
// nothing and says the blast was not read, never a count.
func TestEnrichContext_SignalsOnlySkipsTheBlastWalk(t *testing.T) {
	svc := openSeededGraph(t)
	h := NewHandler(svc)
	for name, tc := range map[string]struct {
		signalsOnly bool
		want        string
	}{
		"signals only": {true, BlastStatusNotRead},
		"full context": {false, ""},
	} {
		body, _ := json.Marshal(EnrichContextRequest{IDs: []string{"a"}, SignalsOnly: tc.signalsOnly})
		rec := postLane(t, h, "/internal/graph/enrich-context", string(body))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp EnrichContextResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		n := resp.Nodes["a"]
		require.NotNil(t, n.Signals, name)
		if tc.want != "" {
			require.Equal(t, tc.want, n.Blast.Status, name)
			_, _, err := n.Blast.Measure()
			require.Error(t, err, "an unread blast is never a count of 0")
		} else {
			require.NotEqual(t, BlastStatusNotRead, n.Blast.Status, name)
		}
	}
}

// A blast walk past its deadline answers the server's 504, not a late reply:
// the caller's own timeout is longer, so it reads the engine's answer.
func TestBlastWalk_PastItsDeadlineIsAGatewayTimeout(t *testing.T) {
	h := NewHandler(openSeededGraph(t))
	mux := http.NewServeMux()
	h.Register(mux)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/internal/graph/blast-walk", strings.NewReader(`{"seed_id":"a"}`))
	mux.ServeHTTP(rec, req)
	require.Equal(t, http.StatusGatewayTimeout, rec.Code, rec.Body.String())
	ok := postLane(t, h, "/internal/graph/blast-walk", `{"seed_id":"a"}`)
	require.Equal(t, http.StatusOK, ok.Code, "within its deadline the walk answers")
}
