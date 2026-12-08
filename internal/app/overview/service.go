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
	// sectionTimeout bounds each section read, so one slow store cannot hold
	// up a chat turn.
	sectionTimeout = 3 * time.Second
	// goodTTL is how long a fully measured overview is served from memory.
	goodTTL = 60 * time.Second
	// degradedTTL is how long an overview with a failed section is served: long
	// enough that a failing store is not hit by every turn, short enough that a
	// recovery shows within seconds. A section whose source is not wired is not
	// a failure.
	degradedTTL = 5 * time.Second
	// driftFetchLimit bounds the drift read; when the read reports it hit its
	// limit, the per-kind counts are a lower bound.
	driftFetchLimit = 200
)

// Service assembles the estate overview. Safe for concurrent use.
type Service struct {
	src Sources
	now func() time.Time

	mu       sync.Mutex // held across a refresh, so concurrent callers share one read
	cached   Overview
	cachedAt time.Time
	ttl      time.Duration
}

// NewService constructs a Service over src.
func NewService(src Sources) *Service {
	return &Service{src: src, now: time.Now}
}

// Get returns the overview, from memory when a recent one is held. It returns
// ErrUnavailable when no section could be measured.
func (s *Service) Get(ctx context.Context) (Overview, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ttl > 0 && s.now().Sub(s.cachedAt) < s.ttl {
		return s.cached, nil
	}
	ov, failed := s.read(ctx)
	if !ov.anyKnown() {
		return Overview{}, fmt.Errorf("Get: %w", ErrUnavailable)
	}
	if ctx.Err() == nil {
		s.cached, s.cachedAt, s.ttl = ov, ov.GeneratedAt, goodTTL
		if failed {
			s.ttl = degradedTTL
		}
	}
	return ov, nil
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
			sctx, cancel := context.WithTimeout(ctx, sectionTimeout)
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
		Known:      true,
		Open:       sum.Total,
		BySeverity: make(map[string]int, len(sum.BySeverity)),
		ByBand:     make(map[string]int, len(sum.ByBand)),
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
	sec.MultiHopMayBeIncomplete, sec.MultiHopKnown = hl.MultiHopMayBeIncomplete()
	return sec, nil
}

func (s *Service) connectors(ctx context.Context) (ConnectorsSection, error) {
	all, err := s.src.Connectors.List(ctx, false)
	if err != nil {
		return ConnectorsSection{}, fmt.Errorf("list connectors: %w", err)
	}
	sec := ConnectorsSection{Known: true, Total: len(all), ByType: map[string]int{}}
	for _, c := range all {
		sec.ByType[string(c.Type)]++
		if !c.Enabled {
			continue
		}
		sec.Enabled++
		if c.SyncStatus == connector.SyncOK {
			sec.SyncOK++
		}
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
	for _, e := range events {
		sec.ByKind[string(e.Kind)]++
	}
	// Events arrive newest first; the stable sort keeps that within a kind.
	sorted := append([]asset.DriftEvent(nil), events...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return rankOf(sorted[i].Kind) < rankOf(sorted[j].Kind)
	})
	if len(sorted) > MaxChangeEvents {
		sorted = sorted[:MaxChangeEvents]
	}
	for _, e := range sorted {
		name := e.AssetName
		if name == "" {
			name = e.AssetID
		}
		sec.Events = append(sec.Events, ChangeEvent{Kind: string(e.Kind), Asset: name, AssetType: e.AssetType, DetectedAt: e.DetectedAt.UTC()})
	}
	return sec, nil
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
