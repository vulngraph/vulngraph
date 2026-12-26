package overview

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Dependencies (consumer-defined interfaces, satisfied by the real services).
type (
	// FindingSummarizer counts open findings. finding.Service implements it.
	FindingSummarizer interface {
		Summary(ctx context.Context, f finding.Filter) (finding.Summary, error)
	}
	// GraphStats reads graph size and build state. explore.NodeStatsProvider
	// implements it; nil when the graph engine is not running.
	GraphStats interface {
		NodeCounts(ctx context.Context) (assets, roles, repos int64, err error)
		GraphHealth(ctx context.Context) (explore.GraphHealth, error)
	}
	// ConnectorLister lists connectors. connector.Service implements it.
	ConnectorLister interface {
		List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
	}
	// DriftReader reads inventory changes. asset.DriftSource implements it.
	DriftReader interface {
		Recent(ctx context.Context, since time.Duration, limit int) (asset.DriftRead, error)
		// RecentKind is Recent narrowed to one kind by the read itself, so
		// the limit applies to that kind alone.
		RecentKind(ctx context.Context, since time.Duration, limit int, kind asset.DriftKind) (asset.DriftRead, error)
	}
	// Suppressions lists every suppression and judges expiry on the service
	// clock. suppress.Service implements it.
	Suppressions interface {
		List(ctx context.Context) ([]suppress.Suppression, error)
		ExpiredNow(sup suppress.Suppression) bool
	}
)

// Sources are the stores the overview reads. A nil source leaves its section
// not measured.
type Sources struct {
	Findings     FindingSummarizer
	Graph        GraphStats
	Connectors   ConnectorLister
	Drift        DriftReader
	Suppressions Suppressions
}

const (
	// defaultSectionTimeout bounds each section read, so one slow store cannot
	// hold up a chat turn.
	defaultSectionTimeout = 3 * time.Second
	// goodTTL is how long a fully measured overview is served from memory.
	goodTTL = 60 * time.Second
	// degradedTTL is how long an overview with a failed section, or a total
	// failure, is remembered: long enough that a failing store is not hit by
	// every turn, short enough that a recovery shows within seconds. A section
	// whose source is not wired is not a failure.
	degradedTTL = 5 * time.Second
	// staleWait is how long a caller waits for a running refresh before it
	// accepts an older overview.
	staleWait = time.Second
	// maxStale is the oldest overview a caller may be given in place of a
	// refresh.
	maxStale = 5 * time.Minute
	// driftFetchLimit bounds the drift read; when the read reports it hit its
	// limit, the per-kind counts are a lower bound.
	driftFetchLimit = 200
)

// Service assembles the estate overview. Safe for concurrent use.
//
// One refresh runs at a time and every caller shares it. The refresh is
// detached from the caller that started it, so that caller going away does not
// fail the others, and each caller stops waiting when its own context ends.
type Service struct {
	src            Sources
	now            func() time.Time
	sectionTimeout time.Duration

	mu       sync.Mutex
	cached   Overview // the last overview with a measured section
	cachedAt time.Time
	ttl      time.Duration // how long cached is fresh; 0 = never read
	failedAt time.Time     // when the last refresh measured nothing; zero = it did not
	inflight *flight
}

// flight is one running read; done closes when ov and err are set.
type flight struct {
	done chan struct{}
	ov   Overview
	err  error
}

// NewService constructs a Service over src.
func NewService(src Sources) *Service {
	return &Service{src: src, now: time.Now, sectionTimeout: defaultSectionTimeout}
}

// Get returns the overview, from memory when a recent one is held. It returns
// ErrUnavailable when no section could be measured; that failure is remembered
// for degradedTTL, so concurrent and back-to-back turns do not each repeat a
// slow read. While a refresh runs, a caller that holds an overview younger than
// maxStale is given it after staleWait.
func (s *Service) Get(ctx context.Context) (Overview, error) {
	s.mu.Lock()
	now := s.now()
	stale, haveStale := s.cached, s.ttl > 0 && now.Sub(s.cachedAt) < maxStale
	if s.ttl > 0 && now.Sub(s.cachedAt) < s.ttl {
		s.mu.Unlock()
		return stale, nil
	}
	if !s.failedAt.IsZero() && now.Sub(s.failedAt) < degradedTTL {
		s.mu.Unlock()
		if haveStale {
			return stale, nil
		}
		return Overview{}, fmt.Errorf("Get: %w", ErrUnavailable)
	}
	r := s.inflight
	if r == nil {
		r = &flight{done: make(chan struct{})}
		s.inflight = r
		loadCtx := context.WithoutCancel(ctx)
		go func() {
			defer func() {
				if p := recover(); p != nil {
					log.FromContext(loadCtx).Error().Interface("panic", p).Msg("overview: refresh panicked")
					r.err = fmt.Errorf("Get: %w", ErrUnavailable)
				}
				s.mu.Lock()
				s.inflight = nil
				s.mu.Unlock()
				close(r.done)
			}()
			s.load(loadCtx, r)
		}()
	}
	s.mu.Unlock()

	var fallback <-chan time.Time
	if haveStale {
		timer := time.NewTimer(staleWait)
		defer timer.Stop()
		fallback = timer.C
	}
	select {
	case <-r.done:
		if r.err != nil && haveStale {
			return stale, nil
		}
		return r.ov, r.err
	case <-fallback:
		return stale, nil
	case <-ctx.Done():
		if haveStale {
			return stale, nil
		}
		return Overview{}, fmt.Errorf("Get: %w", ctx.Err())
	}
}

// load reads the overview once for every waiter and records the outcome; the
// goroutine that calls it settles the flight, also after a panic. The
// cache time is the moment the read finished, so a slow read is not served
// as older than it is.
func (s *Service) load(ctx context.Context, r *flight) {
	ov, failed := s.read(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	done := s.now()
	if !ov.anyKnown() {
		s.failedAt = done
		r.err = fmt.Errorf("Get: %w", ErrUnavailable)
		return
	}
	s.failedAt = time.Time{}
	s.cached, s.cachedAt, s.ttl = ov, done, goodTTL
	if failed {
		s.ttl = degradedTTL
	}
	r.ov = ov
}

func (o Overview) anyKnown() bool {
	return o.Findings.Known || o.Graph.Known || o.Connectors.Known || o.Changes.Known || o.Suppressions.Known
}

// read measures every wired section concurrently. failed is true when a wired
// section errored or panicked.
func (s *Service) read(ctx context.Context) (ov Overview, failed bool) {
	ov.GeneratedAt = s.now().UTC()
	var (
		wg      sync.WaitGroup
		failure atomic.Bool
	)
	run := func(name string, wired bool, read func(ctx context.Context) error) {
		if !wired {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					failure.Store(true)
					log.FromContext(ctx).Error().Interface("panic", r).Str("section", name).Msg("overview: section panicked")
				}
			}()
			sctx, cancel := context.WithTimeout(ctx, s.sectionTimeout)
			defer cancel()
			if err := read(sctx); err != nil {
				failure.Store(true)
				log.FromContext(ctx).Warn().Err(err).Str("section", name).Msg("overview: section not measured")
			}
		}()
	}
	// Each reader assigns its own field, and only on success.
	run("findings", s.src.Findings != nil, func(ctx context.Context) (err error) {
		ov.Findings, err = s.findings(ctx)
		return err
	})
	run("graph", s.src.Graph != nil, func(ctx context.Context) (err error) {
		ov.Graph, err = s.graph(ctx)
		return err
	})
	run("connectors", s.src.Connectors != nil, func(ctx context.Context) (err error) {
		ov.Connectors, err = s.connectors(ctx)
		return err
	})
	run("changes", s.src.Drift != nil, func(ctx context.Context) (err error) {
		ov.Changes, err = s.changes(ctx)
		return err
	})
	run("suppressions", s.src.Suppressions != nil, func(ctx context.Context) (err error) {
		ov.Suppressions, err = s.suppressions(ctx)
		return err
	})
	wg.Wait()
	return ov, failure.Load()
}

func (s *Service) findings(ctx context.Context) (FindingsSection, error) {
	sum, err := s.src.Findings.Summary(ctx, finding.Filter{})
	if err != nil {
		return FindingsSection{}, fmt.Errorf("findings summary: %w", err)
	}
	sec := FindingsSection{
		Known:         true,
		Open:          sum.Total,
		RuntimeAlerts: sum.RuntimeAlerts,
		BySeverity:    make(map[string]int, len(sum.BySeverity)),
		ByBand:        make(map[string]int, len(sum.ByBand)),
	}
	for k, n := range sum.BySeverity {
		sec.BySeverity[string(k)] = n
	}
	for k, n := range sum.ByBand {
		sec.ByBand[k] = n
	}
	sec.TopOwners = topCounts(sum.ByOwner, topBuckets)
	sec.TopEnvironments = topCounts(sum.ByEnvironment, topBuckets)
	return sec, nil
}

// topCounts returns the n largest buckets, biggest first, ties by name. The
// empty key (not resolved yet) is named "unresolved".
func topCounts(m map[string]int, n int) []NameCount {
	out := make([]NameCount, 0, len(m))
	for k, c := range m {
		if k == "" {
			k = "unresolved"
		}
		out = append(out, NameCount{Name: k, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *Service) graph(ctx context.Context) (GraphSection, error) {
	hl, err := s.src.Graph.GraphHealth(ctx)
	if err != nil {
		return GraphSection{}, fmt.Errorf("graph health: %w", err)
	}
	assets, roles, repos, err := s.src.Graph.NodeCounts(ctx)
	if err != nil {
		return GraphSection{}, fmt.Errorf("graph node counts: %w", err)
	}
	sec := GraphSection{Known: true, Ready: hl.Ready, Assets: assets, Roles: roles, Repos: repos}
	if !hl.LastBuiltAt.IsZero() {
		t := hl.LastBuiltAt.UTC()
		sec.LastBuiltAt = &t
	}
	return sec, nil
}

func (s *Service) connectors(ctx context.Context) (ConnectorsSection, error) {
	all, err := s.src.Connectors.List(ctx, false)
	if err != nil {
		return ConnectorsSection{}, fmt.Errorf("list connectors: %w", err)
	}
	now := s.now()
	sec := ConnectorsSection{Known: true, Total: len(all), ByType: map[string]int{}}
	for _, c := range all {
		sec.ByType[string(c.Type)]++
		if !c.Enabled {
			continue
		}
		sec.Enabled++
		sec.countHealth(c.Health(now))
		if c.LastSuccessAt == nil {
			sec.NeverSucceeded++
			continue
		}
		if sec.OldestSuccessAt == nil || c.LastSuccessAt.Before(*sec.OldestSuccessAt) {
			t := c.LastSuccessAt.UTC()
			sec.OldestSuccessAt = &t
		}
	}
	return sec, nil
}

// countHealth adds an enabled connector to its health's bucket. Every
// connector.Health of an enabled connector has one
// (TestConnectorsSection_EveryHealthHasABucket); a disabled one is in none.
func (sec *ConnectorsSection) countHealth(h connector.Health) {
	switch h {
	case connector.HealthOK:
		sec.SyncOK++
	case connector.HealthInProgress:
		sec.InProgress++
	case connector.HealthPartial:
		sec.Partial++
	case connector.HealthStale:
		sec.Stale++
	case connector.HealthPending:
		sec.Pending++
	case connector.HealthError:
		sec.Errored++
	case connector.HealthInterrupted:
		sec.Interrupted++
	case connector.HealthDisabled:
	}
}

// changeKindRank orders kinds for the events list: new exposures first.
var changeKindRank = map[asset.DriftKind]int{
	asset.DriftKindNewExposure:     0,
	asset.DriftKindRemovedExposure: 1,
	asset.DriftKindChanged:         2,
	asset.DriftKindNewAsset:        3,
}

func (s *Service) changes(ctx context.Context) (ChangesSection, error) {
	read, err := s.src.Drift.Recent(ctx, ChangesWindow, driftFetchLimit)
	if err != nil {
		return ChangesSection{}, fmt.Errorf("read changes: %w", err)
	}
	events := read.Events
	sec := ChangesSection{Known: true, ByKind: map[string]int{}, CountsAtLeast: read.Truncated}
	if read.Truncated {
		// A capped feed fills with the most numerous kind (a burst of first
		// sightings), so each kind is counted from its own read, as the
		// Drift page and Home do, and its events join the ranking.
		if events, err = s.changesByKind(ctx, &sec, events); err != nil {
			return ChangesSection{}, err
		}
	} else {
		for _, e := range events {
			sec.ByKind[string(e.Kind)]++
		}
	}
	// Events arrive newest first; the stable sort keeps that within a kind.
	sorted := append([]asset.DriftEvent(nil), events...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return eventRank(sorted[i]) < eventRank(sorted[j])
	})
	if len(sorted) > MaxChangeEvents {
		sorted = sorted[:MaxChangeEvents]
	}
	for _, e := range sorted {
		name := e.AssetName
		if name == "" {
			name = e.AssetID
		}
		// The drift read names the field (image_tag for a moved image tag),
		// so this feed and list_drift_events say the same of one event.
		sec.Events = append(sec.Events, ChangeEvent{
			Kind: string(e.Kind), Asset: name, AssetID: e.AssetID, AssetType: e.AssetType,
			Field: e.Field, OldValue: e.OldValue, NewValue: e.NewValue, DetectedAt: e.DetectedAt.UTC(),
			FirstRecorded: e.FirstRecorded,
		})
	}
	return sec, nil
}

// changesByKind counts each kind from its own read and returns the feed with
// the events those reads add, each once. A kind read cut at its limit keeps
// the counts a lower bound; a failed one fails the section, never a 0.
func (s *Service) changesByKind(ctx context.Context, sec *ChangesSection, feed []asset.DriftEvent) ([]asset.DriftEvent, error) {
	type key struct {
		kind asset.DriftKind
		id   string
		at   time.Time
	}
	seen := map[key]bool{}
	out := make([]asset.DriftEvent, 0, len(feed))
	add := func(e asset.DriftEvent) {
		k := key{e.Kind, e.AssetID, e.DetectedAt}
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	for _, e := range feed {
		add(e)
	}
	sec.CountsAtLeast = false
	for _, kind := range []asset.DriftKind{asset.DriftKindNewAsset, asset.DriftKindChanged, asset.DriftKindNewExposure, asset.DriftKindRemovedExposure} {
		read, err := s.src.Drift.RecentKind(ctx, ChangesWindow, driftFetchLimit, kind)
		if err != nil {
			return nil, fmt.Errorf("read %s changes: %w", kind, err)
		}
		sec.ByKind[string(kind)] = len(read.Events)
		sec.CountsAtLeast = sec.CountsAtLeast || read.Truncated
		for _, e := range read.Events {
			add(e)
		}
	}
	for k, n := range sec.ByKind {
		if n == 0 {
			delete(sec.ByKind, k)
		}
	}
	return out, nil
}

// eventRank orders an event for the list. A name read for the first time is
// no more a change than a first sighting, so it ranks with new assets.
func eventRank(e asset.DriftEvent) int {
	if e.FirstRecorded {
		return rankOf(asset.DriftKindNewAsset)
	}
	return rankOf(e.Kind)
}

func rankOf(k asset.DriftKind) int {
	if r, ok := changeKindRank[k]; ok {
		return r
	}
	return len(changeKindRank)
}

func (s *Service) suppressions(ctx context.Context) (SuppressionsSection, error) {
	all, err := s.src.Suppressions.List(ctx)
	if err != nil {
		return SuppressionsSection{}, fmt.Errorf("list suppressions: %w", err)
	}
	soon := s.now().Add(suppress.ExpiryNoticeWindow)
	sec := SuppressionsSection{Known: true}
	for _, sup := range all {
		switch {
		case s.src.Suppressions.ExpiredNow(sup):
			sec.Expired++
		default:
			sec.Active++
			if sup.ExpiresAt.Before(soon) {
				sec.ExpiringSoon++
			}
		}
	}
	return sec, nil
}
