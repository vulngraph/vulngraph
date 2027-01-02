package osv

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Query is QueryEach's answers merged into one, for a caller asking about a
// bounded package set (one image's packages). A whole-inventory pass uses
// QueryEach, so it never holds every advisory at once.
func (c *Client) Query(ctx context.Context, pkgs []Package) (result map[Package][]Vuln, incomplete map[Package]bool, err error) {
	result, incomplete = map[Package][]Vuln{}, map[Package]bool{}
	err = c.QueryEach(ctx, pkgs, time.Time{}, func(a Answer) error {
		if len(a.Vulns) > 0 {
			result[a.Package] = a.Vulns
		}
		if a.Incomplete {
			incomplete[a.Package] = true
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("Query: %w", err)
	}
	return result, incomplete, nil
}

// Answer is QueryEach's answer for one package.
type Answer struct {
	Package Package
	// Vulns are the advisories affecting Package, each reduced to the answer
	// it gives Package (reducedFor): asked about any other package, they
	// answer nothing.
	Vulns []Vuln
	// Incomplete reports that at least one advisory Package names was not read:
	// Vulns is a LOWER BOUND, not authoritative, so a caller must not infer
	// "advisory withdrawn" from an absent entry (see the OSV reconcile in
	// internal/jobs/osv.go). A package whose ecosystem OSV does not serve is
	// never sent — one such query fails the whole batch — and is answered
	// incomplete with no advisories: unqueried, not clean.
	Incomplete bool
}

// fetched is one advisory read by the fetch pool: v, or err, or skipped when
// the read deadline passed before it was dispatched.
type fetched struct {
	id      string
	v       Vuln
	err     error
	skipped bool
}

// QueryEach resolves the advisories affecting each package and hands fn each
// package's Answer as soon as its last advisory is read. It batch-queries for
// advisory IDs (chunked, paginated), then streams every distinct advisory
// once through a pool of hydrateConcurrency fetches. Each record is matched
// against every package that names it and kept per package reduced to the
// answer it gives that package (reducedFor), so the pass holds the in-flight
// decodes plus ~240 B per (package, advisory) pair still waiting, never a
// record's affected[] past its match.
//
// The waiting answers are accounted (pendingSet) and capped at c.maxPending:
// past it, the waiting package ranked last in pkgs is answered incomplete and
// holds nothing more, so the last packages in pkgs are the first to yield.
// The cap is a backstop and is logged when hit.
//
// Advisories are dispatched for the packages naming the fewest first, so a
// kernel-sized package (~10-13k advisories) does not hold the rest back. Once
// readBy passes (zero: never), no further advisory is dispatched: the
// packages still waiting on one are answered incomplete, so the caller can
// finish what was read and ask again for the rest.
//
// A single advisory failing to hydrate is logged and skipped — the feed
// degrades rather than losing the whole refresh — and its packages are
// answered incomplete. QueryEach errors when every fetch of the pass failed,
// when ctx ends (a capacity deferral or shutdown: the cause is returned and
// nothing further is answered), or when fn errors; answers already handed to
// fn stay handed on.
func (c *Client) QueryEach(ctx context.Context, pkgs []Package, readBy time.Time, fn func(Answer) error) error {
	logger := log.FromContext(ctx)
	rank := make(map[Package]int, len(pkgs))
	for i, p := range pkgs {
		if _, ok := rank[p]; !ok {
			rank[p] = i
		}
	}
	sorted := slices.Clone(pkgs)
	slices.SortFunc(sorted, func(a, b Package) int {
		return cmp.Or(cmp.Compare(a.Ecosystem, b.Ecosystem), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	})
	sorted = slices.Compact(sorted)

	held := &pendingSet{max: c.maxPending, state: make(map[Package]*pending, len(sorted)), refs: map[string]int{}}
	queryable := make([]Package, 0, len(sorted))
	for _, p := range sorted {
		held.state[p] = &pending{answer: Answer{Package: p}, rank: rank[p]}
		if Supported(p.Ecosystem) {
			queryable = append(queryable, p)
		} else {
			held.state[p].answer.Incomplete = true
		}
	}
	if skipped := len(sorted) - len(queryable); skipped > 0 {
		logger.Warn().Int("packages", skipped).
			Msg("osv: packages on ecosystems OSV does not serve were not queried — reported incomplete, not clean")
	}

	idsByPkg, partial, err := c.queryIDs(ctx, queryable)
	if err != nil {
		return fmt.Errorf("QueryEach: %w", err)
	}
	askers := map[string][]Package{}
	for _, p := range sorted {
		// An id listed twice (across pages) is one advisory to wait for.
		slices.Sort(idsByPkg[p])
		idsByPkg[p] = slices.Compact(idsByPkg[p])
		st := held.state[p]
		st.answer.Incomplete = st.answer.Incomplete || partial[p]
		st.remaining, st.ids = len(idsByPkg[p]), len(idsByPkg[p])
		for _, id := range idsByPkg[p] {
			askers[id] = append(askers[id], p)
		}
	}
	// A package naming no advisory is answered now.
	for _, p := range sorted {
		if held.state[p].remaining == 0 {
			if err := fn(held.state[p].answer); err != nil {
				return fmt.Errorf("QueryEach: %w", err)
			}
			delete(held.state, p)
		}
	}

	var stats struct{ fetched, failed, skipped int }
	unique := len(askers)
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var fnErr error
	for r := range c.fetchAll(runCtx, dispatchOrder(sorted, idsByPkg), readBy) {
		if fnErr != nil || ctx.Err() != nil {
			continue // drain: the pass is over
		}
		switch {
		case r.skipped:
			stats.skipped++
		case r.err != nil:
			stats.failed++
			logger.Warn().Err(r.err).Str("osv_id", r.id).Msg("osv hydrate failed; advisory skipped")
		default:
			stats.fetched++
		}
		waiting := askers[r.id]
		delete(askers, r.id) // a record is matched once, and then dropped
		for _, p := range waiting {
			st := held.state[p]
			st.remaining--
			match(held, st, r)
			if st.remaining > 0 {
				continue
			}
			held.release(st)
			delete(held.state, p)
			if err := fn(st.answer); err != nil {
				fnErr = err
				cancel(err)
				break
			}
		}
	}
	if fnErr != nil {
		return fmt.Errorf("QueryEach: %w", fnErr)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("QueryEach: %d of %d advisories fetched before the run ended: %w",
			stats.fetched, unique, context.Cause(ctx))
	}
	// A package still waiting (the dispatch stopped short) was not read in
	// full: it is answered incomplete, never left out of the answer.
	for _, p := range sorted {
		if st, ok := held.state[p]; ok {
			st.answer.Incomplete = true
			if err := fn(st.answer); err != nil {
				return fmt.Errorf("QueryEach: %w", err)
			}
		}
	}
	logger.Info().Int("packages", len(sorted)).Int("advisories", unique).Int("fetched", stats.fetched).
		Int("failed", stats.failed).Int("not_read_by_deadline", stats.skipped).
		Int64("pending_peak_bytes", held.peak).Msg("osv: advisories read")
	if stats.skipped > 0 {
		logger.Warn().Int("advisories", stats.skipped).
			Msg("osv: read deadline passed — packages waiting on these advisories are incomplete and asked again")
	}
	if held.shed > 0 {
		logger.Warn().Int("packages", held.shed).Int64("cap_bytes", held.max).
			Msg("osv: pending answers reached the memory cap — packages ranked last are incomplete and asked again")
	}
	if stats.failed > 0 && stats.fetched == 0 {
		return fmt.Errorf("QueryEach: all %d advisory fetches failed", stats.failed)
	}
	return nil
}

// match applies one read advisory to a waiting package's answer.
func match(held *pendingSet, st *pending, r fetched) {
	p := st.answer.Package
	switch {
	case r.skipped || r.err != nil:
		st.answer.Incomplete = true // an advisory this package needs was not hydrated
	case r.v.withdrawn:
	case targetFor(p.Ecosystem).recheck && r.v.noAffected:
		st.answer.Incomplete = true
	case r.v.affectsPackage(decodedPackage(p)):
		held.retain(st, r.v)
	}
}

// dispatchOrder lists every distinct advisory id once, those of the packages
// naming the fewest first: small packages complete early, and a kernel-sized
// one cannot starve them before a read deadline.
func dispatchOrder(sorted []Package, idsByPkg map[Package][]string) []string {
	bySize := slices.Clone(sorted)
	slices.SortStableFunc(bySize, func(a, b Package) int { return cmp.Compare(len(idsByPkg[a]), len(idsByPkg[b])) })
	seen := map[string]bool{}
	var order []string
	for _, p := range bySize {
		for _, id := range idsByPkg[p] {
			if !seen[id] {
				seen[id] = true
				order = append(order, id)
			}
		}
	}
	return order
}

// fetchAll reads ids through hydrateConcurrency fetches and streams the
// results; ids not dispatched before readBy come back skipped. It stops
// dispatching once ctx ends. The channel closes once every goroutine is done.
func (c *Client) fetchAll(ctx context.Context, ids []string, readBy time.Time) <-chan fetched {
	logger := log.FromContext(ctx)
	out := make(chan fetched, hydrateConcurrency)
	work := make(chan string)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(work)
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error().Any("panic", rec).Msg("osv dispatch panicked; remaining advisories not read")
			}
		}()
		for i, id := range ids {
			if !readBy.IsZero() && time.Now().After(readBy) {
				for _, rest := range ids[i:] {
					select {
					case out <- fetched{id: rest, skipped: true}:
					case <-ctx.Done():
						return
					}
				}
				return
			}
			select {
			case work <- id:
			case <-ctx.Done():
				return
			}
		}
	}()
	for range hydrateConcurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error().Any("panic", rec).Msg("osv fetch worker panicked")
				}
			}()
			// A send also gives up once ctx ends, so a consumer that stopped
			// reading (a panic in fn unwinds QueryEach, which cancels ctx)
			// leaves no goroutine behind.
			for id := range work {
				select {
				case out <- c.fetchOne(ctx, id):
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(out)
		defer func() {
			if rec := recover(); rec != nil {
				logger.Error().Any("panic", rec).Msg("osv fetch pool closer panicked")
			}
		}()
		wg.Wait()
	}()
	return out
}

// fetchOne reads one advisory; a panic is a failed read, not a crash.
func (c *Client) fetchOne(ctx context.Context, id string) (r fetched) {
	r.id = id
	defer func() {
		if rec := recover(); rec != nil {
			log.FromContext(ctx).Error().Any("panic", rec).Str("osv_id", id).Msg("osv hydrate panicked; advisory skipped")
			r.err = errors.New("hydrate panicked")
		}
	}()
	r.v, r.err = c.getVuln(ctx, id)
	return r
}
