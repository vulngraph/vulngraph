package explore

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Every graph engine RPC response names the engine process that answered, the
// graph generation it served and when that graph was last built (graphstore
// Handler). With several engine replicas behind one address they can be a
// rebuild apart, and the serve pod reports the oldest.
const (
	EngineIDHeader         = "X-Graph-Engine"
	EngineGenerationHeader = "X-Graph-Generation"
	EngineBuiltAtHeader    = "X-Graph-Built-At"
	// EngineReadyHeader is "false" on an answer from a replica that has not
	// built a graph yet. Its 503 says nothing about the other replicas behind
	// the same address, so a caller asks once more before falling back.
	EngineReadyHeader = "X-Graph-Ready"
)

// NotReadyReplica reports a 503 from a replica that has not built a graph.
func NotReadyReplica(resp *http.Response) bool {
	return resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get(EngineReadyHeader) == "false"
}

// engineReplicaWindow is how long a replica's build time counts after serve
// last heard from it. A replica that stopped (a deploy replaced it) keeps
// counting until then, which can only make the reported graph look older.
const engineReplicaWindow = 5 * time.Minute

// engineReplicas remembers the latest build time each engine replica reported.
type engineReplicas struct {
	mu   sync.Mutex
	seen map[string]replicaBuild
	now  func() time.Time
}

type replicaBuild struct {
	builtAt time.Time
	heard   time.Time
}

func newEngineReplicas() *engineReplicas {
	return &engineReplicas{seen: map[string]replicaBuild{}, now: time.Now}
}

// observe records the build a response reports. A response without the
// headers (an older engine, a proxy's own error) records nothing, as does a
// nil tracker.
func (e *engineReplicas) observe(h http.Header) {
	id := h.Get(EngineIDHeader)
	if e == nil || id == "" {
		return
	}
	var built time.Time
	if raw := h.Get(EngineBuiltAtHeader); raw != "" {
		ns, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return
		}
		built = time.Unix(0, ns)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for k, b := range e.seen {
		if now.Sub(b.heard) > engineReplicaWindow {
			delete(e.seen, k)
		}
	}
	e.seen[id] = replicaBuild{builtAt: built, heard: now}
}

// oldest is the oldest build among the replicas heard from recently that have
// built a graph. Zero when none has.
func (e *engineReplicas) oldest() time.Time {
	if e == nil {
		return time.Time{}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var out time.Time
	for _, b := range e.seen {
		if now.Sub(b.heard) > engineReplicaWindow || b.builtAt.IsZero() {
			continue
		}
		if out.IsZero() || b.builtAt.Before(out) {
			out = b.builtAt
		}
	}
	return out
}
