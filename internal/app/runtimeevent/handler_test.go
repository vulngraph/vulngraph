package runtimeevent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func keyCtx(scope string, owner auth.Role) context.Context {
	ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "owner@x.example", Role: auth.RoleViewer})
	return auth.ContextWithAPIKey(ctx, auth.APIKeyRecord{ID: "key-a", UserID: "u1", Scope: scope, OwnerRole: owner})
}

func sessionCtx(role auth.Role) context.Context {
	return auth.ContextWithUser(context.Background(), auth.User{ID: "u1", Email: "u@x.example", Role: role})
}

func serve(t *testing.T, h *Handler, ctx context.Context, cluster, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/runtime-events/{cluster}", h.Post)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/runtime-events/"+cluster, strings.NewReader(body))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func handlerRig() (*Handler, *rig) {
	r := newRig()
	return NewHandler(r.svc, nil), r
}

func TestRuntimeEvents_WrongCaller_403(t *testing.T) {
	h, r := handlerRig()
	body := falcoBody("shop", "bare")
	for name, ctx := range map[string]context.Context{
		"viewer session":               sessionCtx(auth.RoleViewer),
		"admin session":                sessionCtx(auth.RoleAdmin),
		"no principal":                 context.Background(),
		"read key":                     keyCtx("read", auth.RoleAdmin),
		"write key":                    keyCtx("write", auth.RoleAdmin),
		"ordinary admin key":           keyCtx("admin", auth.RoleAdmin),
		"inventory key":                keyCtx("inventory", auth.RoleAdmin),
		"runtime key, owner demoted":   keyCtx("runtime_events", auth.RoleAnalyst),
		"runtime key, owner is viewer": keyCtx("runtime_events", auth.RoleViewer),
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, http.StatusForbidden, serve(t, h, ctx, "prod", body).Code)
		})
	}
	require.Empty(t, r.store.rows)
	require.Len(t, r.audit.rows, 6, "audited, bounded per caller and reason: the two sessions of one user, the anonymous caller, and three of the six key refusals")
}

func TestRuntimeEvents_Accepted(t *testing.T) {
	h, r := handlerRig()
	body := strings.Join([]string{falcoBody("shop", "bare"), falcoBody("", ""), falcoBody("shop", "nope")}, "\n")
	rec := serve(t, h, keyCtx("runtime_events", auth.RoleAdmin), "prod", body)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var got map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.Equal(t, map[string]any{"accepted": 3.0, "matched": 2.0, "unmatched": 1.0, "ignored": 0.0}, got)
	require.Len(t, r.store.rows, 3)
	require.Empty(t, r.audit.rows, "accepted requests are not audited")
}

func TestRuntimeEvents_Errors(t *testing.T) {
	ctx := keyCtx("runtime_events", auth.RoleAdmin)
	for name, tc := range map[string]struct {
		cluster, body string
		code          int
	}{
		"not an event":    {"prod", `{"hello":"world"}`, http.StatusBadRequest},
		"not json":        {"prod", `nope`, http.StatusBadRequest},
		"empty":           {"prod", ``, http.StatusBadRequest},
		"unknown cluster": {"nowhere", falcoBody("", ""), http.StatusNotFound},
		"too many events": {"prod", strings.Repeat(falcoBody("", "")+"\n", MaxEvents+1), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := handlerRig()
			rec := serve(t, h, ctx, tc.cluster, tc.body)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
		})
	}
	t.Run("the 400 names the event", func(t *testing.T) {
		h, _ := handlerRig()
		rec := serve(t, h, ctx, "prod", falcoBody("", "")+"\n"+`{"hello":1}`)
		require.Contains(t, rec.Body.String(), "event 1")
	})
	t.Run("unknown and not-live clusters share one body", func(t *testing.T) {
		h, r := handlerRig()
		r.assets.live["staging/cluster"] = false
		a := serve(t, h, ctx, "nowhere", falcoBody("", ""))
		b := serve(t, h, ctx, "staging", falcoBody("", ""))
		require.Equal(t, a.Code, b.Code)
		require.JSONEq(t, stripInstance(a.Body.String()), stripInstance(b.Body.String()))
	})
	t.Run("an oversized body is 413", func(t *testing.T) {
		h, _ := handlerRig()
		mux := http.NewServeMux()
		mux.HandleFunc("POST /api/runtime-events/{cluster}", h.Post)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/runtime-events/prod", strings.NewReader(falcoBody("", "")))
		req.Body = http.MaxBytesReader(httptest.NewRecorder(), req.Body, 20)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		require.Equal(t, http.StatusRequestEntityTooLarge, rec.Code)
	})
	t.Run("a store failure is a 500 without detail", func(t *testing.T) {
		h, r := handlerRig()
		r.store.err = context.DeadlineExceeded
		rec := serve(t, h, ctx, "prod", falcoBody("", ""))
		require.Equal(t, http.StatusInternalServerError, rec.Code)
		require.NotContains(t, rec.Body.String(), "deadline")
	})
}

func stripInstance(body string) string {
	var m map[string]any
	_ = json.Unmarshal([]byte(body), &m)
	delete(m, "instance")
	b, _ := json.Marshal(m)
	return string(b)
}

func TestRuntimeEvents_RateLimited_429WithRetryAfter(t *testing.T) {
	h, _ := handlerRig()
	ctx := keyCtx("runtime_events", auth.RoleAdmin)
	hundred := "[" + strings.TrimSuffix(strings.Repeat(falcoBody("", "")+",", 100), ",") + "]"
	for range 12 {
		require.Equal(t, http.StatusAccepted, serve(t, h, ctx, "prod", hundred).Code)
	}
	rec := serve(t, h, ctx, "prod", hundred)
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	require.NotEmpty(t, rec.Header().Get("Retry-After"))
}

// A cluster name with a slash reaches the handler through the real pattern as
// one path segment when the client escapes it.
func TestRuntimeEvents_ClusterNameWithASlashIsOnePathSegment(t *testing.T) {
	h, r := handlerRig()
	r.assets.assets["region/prod/cluster"] = asset.Asset{ID: "region/prod/cluster", Type: "k8s_cluster", Region: "region/prod"}
	r.assets.live["region/prod/cluster"] = true
	ctx := keyCtx("runtime_events", auth.RoleAdmin)

	require.Equal(t, http.StatusAccepted, serve(t, h, ctx, "region%2Fprod", falcoBody("", "")).Code)
	require.Equal(t, "region/prod/cluster", r.store.rows[0].AssetID)
	require.Equal(t, "region/prod", r.store.rows[0].Cluster)
	require.Equal(t, http.StatusNotFound, serve(t, h, ctx, "region%2Fnope", falcoBody("", "")).Code)
	require.Equal(t, http.StatusNotFound, serve(t, h, ctx, "region/prod", falcoBody("", "")).Code,
		"an unescaped slash is a different path, which no route matches")
}

func TestRuntimeEvents_RequestBudget_429WithRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := handlerRig()
		ctx := keyCtx("runtime_events", auth.RoleAdmin)
		for range 1200 {
			require.Equal(t, http.StatusAccepted, serve(t, h, ctx, "prod", falcoBody("", "")).Code)
		}
		rec := serve(t, h, ctx, "prod", falcoBody("", ""))
		require.Equal(t, http.StatusTooManyRequests, rec.Code)
		require.NotEmpty(t, rec.Header().Get("Retry-After"))
	})
}
