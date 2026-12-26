package explore

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Two engine replicas behind one address answer in turn, a rebuild apart. The
// status reports the OLDER build whichever replica answers, so a lagging
// replica's staleness is never hidden by a fresher one.
func TestGraphStatus_ReportsTheOldestReplicaBuild(t *testing.T) {
	fresh := time.Now().Add(-10 * time.Second).UTC().Truncate(time.Second)
	stale := time.Now().Add(-70 * time.Minute).UTC().Truncate(time.Second)
	replicas := []struct {
		id    string
		built time.Time
	}{{"engine-a", fresh}, {"engine-b", stale}}
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep := replicas[int(calls.Add(1)-1)%len(replicas)]
		w.Header().Set(EngineIDHeader, rep.id)
		w.Header().Set(EngineGenerationHeader, "7")
		w.Header().Set(EngineBuiltAtHeader, strconv.FormatInt(rep.built.UnixNano(), 10))
		_, _ = fmt.Fprintf(w, `{"ready":true,"node_count":5,"last_built":%q,"refresh_interval_seconds":1800}`, rep.built.Format(time.RFC3339Nano))
	}))
	defer srv.Close()
	rpc := NewEngineRPCRepo(srv.URL, "")
	h := NewHandler(NewService(graph()), rpc).WithNodeStats(rpc)

	first := getStatus(t, h) // engine-a answers; engine-b not heard from yet
	require.Equal(t, fresh.Format(time.RFC3339), first["last_built_at"])
	second := getStatus(t, h) // engine-b answers with the older build
	require.Equal(t, stale.Format(time.RFC3339), second["last_built_at"])
	require.Equal(t, true, second["behind"], "70 minutes is over two 30-minute sweeps: behind")
	third := getStatus(t, h) // engine-a again: still the oldest
	require.Equal(t, stale.Format(time.RFC3339), third["last_built_at"])
}

func TestEngineReplicas_Window(t *testing.T) {
	now := time.Now()
	e := newEngineReplicas()
	e.now = func() time.Time { return now }
	header := func(id string, built time.Time) http.Header {
		h := http.Header{}
		h.Set(EngineIDHeader, id)
		if !built.IsZero() {
			h.Set(EngineBuiltAtHeader, strconv.FormatInt(built.UnixNano(), 10))
		}
		return h
	}
	require.True(t, e.oldest().IsZero())
	e.observe(http.Header{}) // no engine id: a proxy's own answer
	e.observe(header("never-built", time.Time{}))
	require.True(t, e.oldest().IsZero(), "a replica that never built names no build")

	old := now.Add(-time.Hour)
	e.observe(header("a", old))
	e.observe(header("b", now.Add(-time.Minute)))
	require.True(t, old.Equal(e.oldest()))

	// a stops answering (a deploy replaced it): it counts until the window ends.
	now = now.Add(engineReplicaWindow - time.Second)
	e.observe(header("b", now))
	require.True(t, old.Equal(e.oldest()))
	now = now.Add(2 * time.Second)
	e.observe(header("b", now))
	require.True(t, now.Equal(e.oldest()), "a replica not heard from within the window no longer counts")

	var nilTracker *engineReplicas
	nilTracker.observe(header("a", now))
	require.True(t, nilTracker.oldest().IsZero())
}
