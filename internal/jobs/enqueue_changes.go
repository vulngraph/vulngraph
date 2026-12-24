package jobs

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Between periodic sweeps, every sync tick asks each AWS account's CloudTrail
// event history whether anything wrote to a scope since the sweep last read
// it, and syncs the account soon after a write rather than at its next
// periodic sweep (aws.ProbeChanges). A probe only ever brings a sync forward:
// a quiet or unreadable history never postpones one, and the periodic sweep
// and its backoff are unchanged.

const (
	// changeSyncFloor is the shortest gap between a connector's last sync
	// attempt and a sync a probe asks for. A busy account keeps writing, so
	// without it the account would sync back to back.
	changeSyncFloor = 15 * time.Minute
	// changeSyncBudget is the most change-triggered syncs one account gets an
	// hour. An account still writing past it is one whose writes the probe
	// cannot tell from churn, so it falls back to its periodic schedule.
	changeSyncBudget = 2
	// changeProbeConcurrency bounds accounts probed at once. Each probe reads
	// all its regions at once (aws.ProbeChanges).
	changeProbeConcurrency = 6
	// changeProbeTimeout bounds one account's probe: its region reads, which
	// run in one wave, plus the connector and scope reads around them.
	changeProbeTimeout = aws.ProbeRegionTimeout + 15*time.Second
	// changeProbePhase bounds every probe of one tick, inside the sweep job's
	// own five minutes: an account not started by then is probed next tick,
	// and the tick order rotates so it is not the same one each time.
	changeProbePhase = 3 * time.Minute
)

// awsChangeProber is the AWS collector's history probe. *aws.Collector implements it.
type awsChangeProber interface {
	ProbeChanges(ctx context.Context, cfg map[string]string, reads map[string]time.Time, now time.Time) (aws.ChangeProbe, error)
}

// changeConnectors is what a probe reads of a connector. *connector.Service implements it.
type changeConnectors interface {
	Get(ctx context.Context, id string) (connector.Connector, error)
	ScopeReads(ctx context.Context, connectorID string) (map[string]time.Time, error)
}

// changeSyncClient inserts the syncs a probe asks for and counts the recent ones.
type changeSyncClient interface {
	jobInserter
	jobLister
}

// awsProber returns the registered AWS collector's probe, nil when none is registered.
func awsProber(registry *collect.Registry) awsChangeProber {
	if registry == nil {
		return nil
	}
	c, err := registry.For(connector.TypeAWS)
	if err != nil {
		return nil
	}
	p, _ := c.(awsChangeProber)
	return p
}

// changeTrigger is one account a probe found written since its last read.
type changeTrigger struct {
	connector connector.Connector
	write     aws.ScopeWrite // the earliest write
	scopes    []string       // every written scope
}

// probeEligible reports whether a probe may bring c's sync forward. A
// connector whose last sync failed keeps its periodic retry cadence: syncing
// it on every write would retry a failure far more often than that.
func probeEligible(c connector.Connector) bool {
	return c.LastSyncedAt != nil && c.LastSuccessAt != nil && !c.LastSuccessAt.Before(*c.LastSyncedAt)
}

// rotateCandidates starts the candidate list at an offset that moves every
// tick, so a tick that runs out of time leaves different accounts each time.
func rotateCandidates(candidates []connector.Connector, now time.Time) []connector.Connector {
	if len(candidates) < 2 {
		return candidates
	}
	offset := int((now.Unix() / int64(enqueueCheckInterval/time.Second)) % int64(len(candidates)))
	return append(slices.Clone(candidates[offset:]), candidates[:offset]...)
}

// probeChangedConnectors probes each eligible candidate and returns the ones
// written since their last read. A probe that fails, or reads only part of an
// account's history, is logged, counted and asks for nothing: the account
// keeps its periodic schedule.
func probeChangedConnectors(ctx context.Context, store changeConnectors, prober awsChangeProber, metrics *obs.Metrics, candidates []connector.Connector, now time.Time) []changeTrigger {
	candidates = slices.DeleteFunc(slices.Clone(candidates), func(c connector.Connector) bool { return !probeEligible(c) })
	if len(candidates) == 0 {
		return nil
	}
	candidates = rotateCandidates(candidates, now)
	phase, cancel := context.WithTimeout(ctx, changeProbePhase)
	defer cancel()
	found := make([]*changeTrigger, len(candidates))
	skipped := eachConnector(phase, len(candidates), func(ctx context.Context, i int) {
		found[i] = probeConnector(ctx, store, prober, metrics, candidates[i].ID, now)
	})
	if skipped > 0 {
		countUnprobed(ctx, store, metrics, candidates[len(candidates)-skipped:])
	}
	var out []changeTrigger
	for _, t := range found {
		if t != nil {
			out = append(out, *t)
		}
	}
	return out
}

// countUnprobed counts the scopes of accounts the tick had no time for as
// unread: nothing is known about them this tick.
func countUnprobed(ctx context.Context, store changeConnectors, metrics *obs.Metrics, unprobed []connector.Connector) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	ids := make([]string, len(unprobed))
	for i, c := range unprobed {
		ids[i] = c.ID
		reads, err := store.ScopeReads(ctx, c.ID)
		if err != nil || len(reads) == 0 {
			metrics.ObserveChangeProbe(obs.ChangeProbeUnread, 1)
			continue
		}
		metrics.ObserveChangeProbe(obs.ChangeProbeUnread, len(reads))
	}
	log.FromContext(ctx).Warn().Strs("connector_ids", ids).
		Msg("change probe: the tick ran out of time; these accounts are unread this tick; the order rotates, so later ticks reach them")
}

func probeConnector(ctx context.Context, store changeConnectors, prober awsChangeProber, metrics *obs.Metrics, id string, now time.Time) *changeTrigger {
	logger := log.FromContext(ctx).With().Str("connector_id", id).Logger()
	c, err := store.Get(ctx, id)
	if err != nil {
		logger.Warn().Err(err).Msg("change probe: connector unreadable; it keeps its periodic schedule")
		return nil
	}
	reads, err := store.ScopeReads(ctx, id)
	if err != nil {
		logger.Warn().Err(err).Msg("change probe: scope read times unreadable; it keeps its periodic schedule")
		return nil
	}
	if !c.Enabled || len(reads) == 0 {
		return nil
	}
	probe, err := prober.ProbeChanges(ctx, c.Config, reads, now)
	if err != nil {
		metrics.ObserveChangeProbe(obs.ChangeProbeUnread, len(reads))
		logger.Warn().Err(err).Msg("change probe: CloudTrail history unreadable; the account keeps its periodic schedule")
		return nil
	}
	metrics.ObserveChangeProbe(obs.ChangeProbeChanged, len(probe.Changed))
	metrics.ObserveChangeProbe(obs.ChangeProbeUnread, len(probe.Unread))
	metrics.ObserveChangeProbe(obs.ChangeProbeQuiet, len(reads)-len(probe.Changed)-len(probe.Unread))
	if len(probe.Unread) > 0 {
		scopes := make([]string, 0, len(probe.Unread))
		for scope, why := range probe.Unread {
			scopes = append(scopes, scope+": "+why)
		}
		sort.Strings(scopes)
		logger.Warn().Strs("unread", scopes).
			Msg("change probe: some scopes' CloudTrail history was not read; nothing is known about them and they keep their periodic schedule")
	}
	earliest, ok := probe.Earliest()
	if !ok {
		return nil
	}
	return &changeTrigger{connector: c, write: earliest, scopes: probe.Scopes()}
}

// eachConnector runs fn for i in [0, n) with at most changeProbeConcurrency
// in flight, each under changeProbeTimeout, and returns how many it did not
// start because ctx ended: always the last ones. A panicking call is logged
// and leaves index i as fn left it.
func eachConnector(ctx context.Context, n int, fn func(context.Context, int)) int {
	var wg sync.WaitGroup
	sem := make(chan struct{}, changeProbeConcurrency)
	for i := range n {
		sem <- struct{}{}
		if ctx.Err() != nil {
			<-sem
			wg.Wait()
			return n - i
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					log.FromContext(ctx).Error().Any("panic", rec).Msg("change probe: an account's probe panicked; it keeps its periodic schedule")
				}
			}()
			cctx, cancel := context.WithTimeout(ctx, changeProbeTimeout)
			defer cancel()
			fn(cctx, i)
		}()
	}
	wg.Wait()
	return 0
}

// recentChangeSyncs counts the change-triggered syncs inserted for id in the
// last hour, up to one past changeSyncBudget.
func recentChangeSyncs(ctx context.Context, client jobLister, id string, now time.Time) (int, error) {
	list, err := client.JobList(ctx, river.NewJobListParams().Kinds(SyncConnectorArgs{}.Kind()).
		Where("args->>'connector_id' = @connector_id AND args->>'changed_at' IS NOT NULL AND created_at > @since",
			river.NamedArgs{"connector_id": id, "since": now.Add(-time.Hour)}).
		First(changeSyncBudget+1))
	if err != nil {
		return 0, fmt.Errorf("recentChangeSyncs: %w", err)
	}
	return len(list.Jobs), nil
}

// scheduleChangeSync inserts the sync a probe asked for, unless the account
// already used its hourly budget, no earlier than changeSyncFloor after the
// connector's last sync attempt and never later than its periodic sync is
// due, which it would otherwise displace (SyncConnectorArgs is unique while
// scheduled). An already queued or scheduled sync covers the write and
// absorbs this one. A running sync may have read the scope before the write;
// the scope then keeps its older read time, so the next tick's probe finds
// the write again and asks once more.
func scheduleChangeSync(ctx context.Context, client changeSyncClient, metrics *obs.Metrics, t changeTrigger, base time.Duration, now time.Time) error {
	logger := log.FromContext(ctx).With().Str("connector_id", t.connector.ID).
		Strs("scopes", t.scopes).Str("event_source", t.write.EventSource).Str("event_name", t.write.EventName).
		Time("event_time", t.write.At).Logger()
	n, err := recentChangeSyncs(ctx, client, t.connector.ID, now)
	if err != nil {
		return fmt.Errorf("scheduleChangeSync: %w", err)
	}
	if n >= changeSyncBudget {
		metrics.ObserveChangeSyncBudgetExhausted()
		logger.Warn().Int("budget_per_hour", changeSyncBudget).
			Msg("change probe: account used its hourly change-triggered syncs; this write waits for the periodic sweep")
		return nil
	}
	at := now
	if last := t.connector.LastSyncedAt; last != nil {
		at = laterOf(now, earlierOf(last.Add(changeSyncFloor), last.Add(backoffInterval(int(t.connector.SyncStreak), base))))
	}
	var opts *river.InsertOpts
	if at.After(now) {
		opts = &river.InsertOpts{ScheduledAt: at}
	}
	res, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: t.connector.ID, ChangedAt: t.write.At.UnixMilli(), ChangedScopes: t.scopes}, opts)
	if err != nil {
		return fmt.Errorf("scheduleChangeSync: %s: %w", t.connector.ID, err)
	}
	logger.Info().Time("sync_at", at).Bool("reprobe_after_running_sync", !futureSyncCoversChange(res)).
		Msg("sync sweep: CloudTrail shows a write since the last read — sync scheduled")
	return nil
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func earlierOf(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// readChangedScopes reports whether a sync read every scope its probe found
// written, in full: read, and not also unread (a scope the deadline cut while
// it led the sweep is stamped read so it stops leading, yet was not read in
// full). Only then do its findings reflect the change; anything less is
// unknown, and is not measured as the change reaching them.
func readChangedScopes(changed, read, unread []string) bool {
	if len(changed) == 0 {
		return false
	}
	for _, scope := range changed {
		if !slices.Contains(read, scope) || slices.Contains(unread, scope) {
			return false
		}
	}
	return true
}

type changeOriginKey struct{}

// withChangeOrigin marks the work under ctx as caused by a cloud change at ms
// (unix milliseconds), so the findings it offers for enrichment carry it and
// their scoring can be measured from the change (obs.ChangeStageScored).
func withChangeOrigin(ctx context.Context, ms int64) context.Context {
	if ms <= 0 {
		return ctx
	}
	return context.WithValue(ctx, changeOriginKey{}, ms)
}

// changeOriginFrom is ctx's change origin, 0 when the work has none.
func changeOriginFrom(ctx context.Context) int64 {
	ms, _ := ctx.Value(changeOriginKey{}).(int64)
	return ms
}

// observeChangeLatency records one change reaching stage now, and logs it.
func observeChangeLatency(ctx context.Context, metrics *obs.Metrics, stage string, origins []int64, now time.Time) {
	var lags []float64
	for _, ms := range origins {
		if ms > 0 {
			lag := now.Sub(time.UnixMilli(ms)).Seconds()
			metrics.ObserveChangeLatency(stage, lag)
			lags = append(lags, lag)
		}
	}
	if len(lags) == 0 {
		return
	}
	log.FromContext(ctx).Info().Str("stage", stage).Int("samples", len(lags)).
		Float64("min_seconds", slices.Min(lags)).Float64("max_seconds", slices.Max(lags)).
		Msg("change latency: CloudTrail change to " + strings.ReplaceAll(stage, "_", " "))
}
