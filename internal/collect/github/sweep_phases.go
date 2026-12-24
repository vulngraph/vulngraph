package github

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// phaseCalls counts the GitHub API requests one phase of a sweep made.
// notModified is the conditional GETs GitHub answered 304, which its rate
// limit does not charge; secondary is the secondary-limit back-offs it asked
// for; limited is the requests refused or never sent for an exhausted budget.
type phaseCalls struct {
	rest, graphql, notModified, secondary, limited atomic.Int64
}

type phaseCallsKey struct{}

// countRequest records one answered API request on the phase ctx carries.
func countRequest(ctx context.Context, req *http.Request, resp *http.Response) {
	p, _ := ctx.Value(phaseCallsKey{}).(*phaseCalls)
	if p == nil {
		return
	}
	if resourceOf(req) == resourceGraphQL {
		p.graphql.Add(1)
	} else {
		p.rest.Add(1)
	}
	if resp.StatusCode == http.StatusNotModified {
		p.notModified.Add(1)
	}
}

func countSecondary(ctx context.Context) {
	if p, _ := ctx.Value(phaseCallsKey{}).(*phaseCalls); p != nil {
		p.secondary.Add(1)
	}
}

func countLimited(ctx context.Context) {
	if p, _ := ctx.Value(phaseCallsKey{}).(*phaseCalls); p != nil {
		p.limited.Add(1)
	}
}

// sweepPhases times each phase of one Collect and counts its requests, for
// the one line a sweep logs when it ends: without it, a sweep that ran out of
// time says only that it did.
type sweepPhases struct {
	started time.Time
	mu      sync.Mutex
	order   []string
	phases  map[string]*phaseTiming
}

type phaseTiming struct {
	took  time.Duration
	calls phaseCalls
}

func newSweepPhases() *sweepPhases {
	return &sweepPhases{started: time.Now(), phases: map[string]*phaseTiming{}}
}

// phase returns a ctx that counts requests against name, and the func that
// ends its timing. A phase run twice adds up.
func (s *sweepPhases) phase(ctx context.Context, name string) (context.Context, func()) {
	s.mu.Lock()
	p, ok := s.phases[name]
	if !ok {
		p = &phaseTiming{}
		s.phases[name] = p
		s.order = append(s.order, name)
	}
	s.mu.Unlock()
	started := time.Now()
	return context.WithValue(ctx, phaseCallsKey{}, &p.calls), func() {
		s.mu.Lock()
		p.took += time.Since(started)
		s.mu.Unlock()
	}
}

// log writes the sweep's phases, each with its wall time and requests, and
// what the token had left of each budget. Phases run concurrently, so their
// times add up to more than the sweep's.
func (s *sweepPhases) log(ctx context.Context, token string, repos int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	phases := zerolog.Dict()
	var rest, graphql, notModified int64
	for _, name := range s.order {
		p := s.phases[name]
		rest += p.calls.rest.Load()
		graphql += p.calls.graphql.Load()
		notModified += p.calls.notModified.Load()
		phases.Dict(name, zerolog.Dict().
			Int64("ms", p.took.Milliseconds()).
			Int64("rest", p.calls.rest.Load()).
			Int64("graphql", p.calls.graphql.Load()).
			Int64("not_modified", p.calls.notModified.Load()).
			Int64("secondary_backoffs", p.calls.secondary.Load()).
			Int64("rate_limited", p.calls.limited.Load()))
	}
	ev := log.FromContext(ctx).Info().Int("repos", repos).
		Int64("ms", time.Since(s.started).Milliseconds()).
		Int64("rest", rest).Int64("graphql", graphql).Int64("not_modified", notModified).
		Dict("phases", phases)
	if token != "" {
		for _, resource := range []string{resourceCore, resourceGraphQL} {
			rs, ok := knownRateState(token, resource)
			if !ok {
				continue
			}
			if known, remaining, limit := rs.budget(); known {
				ev = ev.Int(resource+"_remaining", remaining).Int(resource+"_limit", limit)
			}
		}
	}
	ev.Msg("github: sweep phases")
}
