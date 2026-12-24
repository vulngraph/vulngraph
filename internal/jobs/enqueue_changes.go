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
	// changeProbeConcurrency bounds accounts probed at once. Each probe reads
	// its regions concurrently (aws.ProbeChanges).
	changeProbeConcurrency = 6
	// changeProbeTimeout bounds one account's probe.
	changeProbeTimeout = 90 * time.Second
	// changeProbePhase bounds every probe of one tick, inside the sweep job's
	// own five minutes: an account not started by then is probed next tick.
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
	write     aws.ScopeWrite
}

// probeChangedConnectors probes each candidate and returns the ones written
// since their last read, in candidate order. A probe that fails, or reads
// only part of an account's history, is logged and asks for nothing: the
// account keeps its periodic schedule.
func probeChangedConnectors(ctx context.Context, store changeConnectors, prober awsChangeProber, metrics *obs.Metrics, candidates []connector.Connector, now time.Time) []changeTrigger {
	if len(candidates) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, changeProbePhase)
	defer cancel()
	found := make([]*changeTrigger, len(candidates))
	if skipped := eachConnector(ctx, len(candidates), func(ctx context.Context, i int) {
		found[i] = probeConnector(ctx, store, prober, metrics, candidates[i].ID, now)
	}); skipped > 0 {
		log.FromContext(ctx).Warn().Int("accounts", skipped).
			Msg("change probe: the tick ran out of time; these accounts are probed next tick")
	}
	var out []changeTrigger
	for _, t := range found {
		if t != nil {
			out = append(out, *t)
		}
	}
	return out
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
	return &changeTrigger{connector: c, write: earliest}
}

// eachConnector runs fn for i in [0, n) with at most changeProbeConcurrency
// in flight, each under changeProbeTimeout, and returns how many it did not
// start because ctx ended. A panicking call is logged and leaves index i as
// fn left it.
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
					log.FromContext(ctx).Error().Any("panic", rec).Msg("change probe panicked; that account keeps its periodic schedule")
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

// scheduleChangeSync inserts the sync a probe asked for, no earlier than
// changeSyncFloor after the connector's last sync attempt. An already queued
// or scheduled sync covers the write and absorbs this one. A running sync may
// have read the scope before the write; the scope then keeps its older read
// time, so the next tick's probe finds the write again and asks once more.
func scheduleChangeSync(ctx context.Context, client jobInserter, t changeTrigger, now time.Time) error {
	at := now
	if last := t.connector.LastSyncedAt; last != nil && last.Add(changeSyncFloor).After(now) {
		at = last.Add(changeSyncFloor)
	}
	var opts *river.InsertOpts
	if at.After(now) {
		opts = &river.InsertOpts{ScheduledAt: at}
	}
	res, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: t.connector.ID, ChangedAt: t.write.At.UnixMilli()}, opts)
	if err != nil {
		return fmt.Errorf("scheduleChangeSync: %s: %w", t.connector.ID, err)
	}
	log.FromContext(ctx).Info().Str("connector_id", t.connector.ID).
		Str("scope", t.write.Scope).Str("event_source", t.write.EventSource).Str("event_name", t.write.EventName).
		Time("event_time", t.write.At).Time("sync_at", at).Bool("reprobe_after_running_sync", !futureSyncCoversChange(res)).
		Msg("sync sweep: CloudTrail shows a write since the last read — sync scheduled")
	return nil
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
