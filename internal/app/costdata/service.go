package costdata

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"

	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
)

// Repo is the storage interface the Service depends on.
type Repo interface {
	SaveSnapshots(ctx context.Context, snaps []CostSnapshot) error
	ListRecent(ctx context.Context, connectorID string, days int) ([]CostSnapshot, error)
	ListWindow(ctx context.Context, days int) ([]CostSnapshot, error)
	PruneSnapshots(ctx context.Context, connectorID string, days int) error
	AWSConnectors(ctx context.Context) ([]ConnectorRef, error)
	DetectAnomalies(ctx context.Context, connectorID string) ([]CostAnomaly, error)
	SnapshotCounts(ctx context.Context) (map[string]SnapshotCount, error)
	SaveStatus(ctx context.Context, st CollectStatus) error
	MarkNotAttempted(ctx context.Context, connectorIDs []string) error
	ListStatuses(ctx context.Context) ([]CollectStatus, error)
	SaveRun(ctx context.Context, run RunState) error
	LoadRun(ctx context.Context) (RunState, error)
}

// statusWriteTimeout bounds a status write. The write runs on a context
// detached from the caller's cancellation: the attempt it records is often the
// one that just ran out of time, and an unrecorded timeout would leave the
// previous outcome (an old "ok") on the Cost page.
const statusWriteTimeout = 10 * time.Second

// snapshotWriteChunk and snapshotWriteBudget bound the snapshot save and prune
// of one collection, which run detached from the caller's cancellation
// (Collect). A management account answers for every member (service x linked
// account x day x 30 days), which can be hundreds of thousands of rows: each
// chunk is its own transaction, so a write cut off keeps the chunks it
// finished. The budget is one deadline for the whole save and prune, so that
// with the status write (statusWriteTimeout) it ends inside the 60 seconds a
// stopping worker gets.
const (
	snapshotWriteChunk  = 5000
	snapshotWriteBudget = 40 * time.Second
)

// Service provides cost data collection and anomaly detection.
type Service struct {
	repo Repo
	idle IdleSource
	// findings links an idle item's DNS records to their takeover findings.
	findings ResourceFindings
	now      func() time.Time

	// fetchCost and fetchUsage are the Cost Explorer reads; tests replace them.
	fetchCost  func(ctx context.Context, cfg awssdk.Config, days int) ([]collectaws.CostEntry, error)
	fetchUsage usageFetcher
	// usage and security are the security spend rules (WithSecurityUsage);
	// usage nil leaves them off.
	usage    UsageRepo
	security SecurityThresholds
	// writeBudget is snapshotWriteBudget; tests shorten it.
	writeBudget time.Duration
}

func NewService(repo Repo) *Service {
	return &Service{repo: repo, now: time.Now, fetchCost: collectaws.FetchCostByService, fetchUsage: collectaws.FetchSecurityUsage,
		writeBudget: snapshotWriteBudget}
}

// Collect fetches the last 30 days of daily cost data from AWS Cost Explorer and
// persists them as snapshots for the given connector/account.
//
// It returns the classified CollectStatus as well as the error, and stores that
// status, so a caller cannot accidentally reduce a permission denial to "nothing
// happened". A status that cannot be stored is part of the returned error, with
// the outcome still set. A cancelled call returns no outcome and stores none. A
// nil error with Outcome == OutcomeEmpty is a real
// outcome, not a success: SaveSnapshots is a no-op on an empty batch, so before
// this the "the API returned nothing" case was indistinguishable from a healthy
// collection.
func (s *Service) Collect(ctx context.Context, connectorID, accountID string, awsCfg awssdk.Config) (CollectStatus, error) {
	st := CollectStatus{
		ConnectorID: connectorID,
		AccountID:   accountID,
		AttemptAt:   s.now(),
	}

	entries, err := s.fetchCost(ctx, awsCfg, usageWindowDays)
	if err != nil {
		// Cancelled (a shutdown), not timed out: nothing is known about the
		// connector, so no outcome is classified or stored. A deadline is a real
		// timeout and is recorded below.
		if errors.Is(ctx.Err(), context.Canceled) {
			return st, fmt.Errorf("Collect: %w", err)
		}
		st.Outcome = ClassifyCollectError(err)
		return st, fmt.Errorf("Collect: %w", errors.Join(err, s.saveStatus(ctx, st)))
	}
	st.Fetched = len(entries)

	snaps := make([]CostSnapshot, 0, len(entries))
	for _, e := range entries {
		// Each row is keyed by the account Cost Explorer attributes it to: a
		// management account answers for every member of its organization.
		acct := e.AccountID
		if acct == "" {
			acct = accountID
		}
		snaps = append(snaps, CostSnapshot{
			ConnectorID: connectorID,
			AccountID:   acct,
			Service:     e.Service,
			CostUSD:     e.CostUSD,
			PeriodDate:  e.Date,
		})
	}

	// The answer is billed and in hand, so a shutdown arriving now (a deploy's
	// SIGTERM) must not discard it and record a store_error: the write runs
	// detached from the caller's cancellation, under one deadline for the save
	// and the prune (snapshotWriteBudget).
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.writeBudget)
	defer cancel()
	if err := s.saveSnapshots(ctx, wctx, snaps); err != nil {
		st.Outcome = OutcomeStoreError
		return st, fmt.Errorf("Collect: %w", errors.Join(err, s.saveStatus(ctx, st)))
	}
	// Retention only after a whole save: a failed or cut-short collection
	// never shrinks what is stored.
	if err := s.repo.PruneSnapshots(wctx, connectorID, SnapshotRetentionDays); err != nil {
		st.Outcome = OutcomeStoreError
		return st, fmt.Errorf("Collect: %w", errors.Join(err, s.saveStatus(ctx, st)))
	}

	st.Outcome = OutcomeOK
	if len(snaps) == 0 {
		st.Outcome = OutcomeEmpty
	}
	st.UsageOutcome = s.collectUsage(ctx, connectorID, accountID, awsCfg, entries)
	if err := s.saveStatus(ctx, st); err != nil {
		return st, fmt.Errorf("Collect: %w", err)
	}
	return st, nil
}

// saveSnapshots writes a collection's snapshots on wctx in chunks
// (snapshotWriteChunk). The first chunk is written even when ctx, the
// caller's, has already ended: the answer is billed. Once ctx has ended no
// further chunk starts, so a stopping worker finishes the chunk in flight and
// stops. A save cut short is an error naming the rows left; the next
// collection writes them.
func (s *Service) saveSnapshots(ctx, wctx context.Context, snaps []CostSnapshot) error {
	for start := 0; start < len(snaps); start += snapshotWriteChunk {
		if start > 0 && ctx.Err() != nil {
			return fmt.Errorf("saveSnapshots: stopped by shutdown with %d of %d rows unsaved: %w", len(snaps)-start, len(snaps), ctx.Err())
		}
		chunk := snaps[start:min(start+snapshotWriteChunk, len(snaps))]
		if err := s.repo.SaveSnapshots(wctx, chunk); err != nil {
			return fmt.Errorf("saveSnapshots: %d of %d rows unsaved: %w", len(snaps)-start, len(snaps), err)
		}
	}
	return nil
}

// RecordStatus stores a collection outcome the Service could not observe itself
// — a connector whose config never produced an AWS config, so Collect was never
// reached. Without this the config-error skip left no trace anywhere.
func (s *Service) RecordStatus(ctx context.Context, st CollectStatus) error {
	if st.AttemptAt.IsZero() {
		st.AttemptAt = s.now()
	}
	if err := s.saveStatus(ctx, st); err != nil {
		return fmt.Errorf("RecordStatus: %w", err)
	}
	return nil
}

// RecordNotAttempted records that a run ended before reaching these
// connectors, keeping each one's last real attempt time.
func (s *Service) RecordNotAttempted(ctx context.Context, connectorIDs []string) error {
	if len(connectorIDs) == 0 {
		return nil
	}
	wctx, cancel := detachedWrite(ctx)
	defer cancel()
	if err := s.repo.MarkNotAttempted(wctx, connectorIDs); err != nil {
		return fmt.Errorf("RecordNotAttempted: %w", err)
	}
	return nil
}

// RecordRun records whether collection is switched on, so serve can say so.
func (s *Service) RecordRun(ctx context.Context, enabled bool) error {
	wctx, cancel := detachedWrite(ctx)
	defer cancel()
	if err := s.repo.SaveRun(wctx, RunState{Known: true, Enabled: enabled, RanAt: s.now()}); err != nil {
		return fmt.Errorf("RecordRun: %w", err)
	}
	return nil
}

func (s *Service) saveStatus(ctx context.Context, st CollectStatus) error {
	wctx, cancel := detachedWrite(ctx)
	defer cancel()
	if err := s.repo.SaveStatus(wctx, st); err != nil {
		return fmt.Errorf("save collection status: %w", err)
	}
	return nil
}

func detachedWrite(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), statusWriteTimeout)
}

// GetSnapshots returns recent cost snapshots for a connector.
func (s *Service) GetSnapshots(ctx context.Context, connectorID string, days int) ([]CostSnapshot, error) {
	if days <= 0 {
		days = 30
	}
	out, err := s.repo.ListRecent(ctx, connectorID, days)
	if err != nil {
		return nil, fmt.Errorf("GetSnapshots: %w", err)
	}
	return out, nil
}

// GetAnomalies returns spending anomalies for a connector: the repository's
// rolling-average rule (see the package doc), plus detectResourceAnomalies
// over the last 30 days of snapshots for services the first rule did not flag.
// A failed snapshot read is returned as an error rather than reported as
// "no further anomalies".
func (s *Service) GetAnomalies(ctx context.Context, connectorID string) ([]CostAnomaly, error) {
	out, err := s.repo.DetectAnomalies(ctx, connectorID)
	if err != nil {
		return nil, fmt.Errorf("GetAnomalies: %w", err)
	}
	snaps, err := s.repo.ListRecent(ctx, connectorID, 30)
	if err != nil {
		return nil, fmt.Errorf("GetAnomalies: %w", err)
	}
	covered := make(map[string]bool, len(out))
	for _, a := range out {
		covered[a.ConnectorID+"|"+a.Service] = true
	}
	for _, a := range detectResourceAnomalies(sumAccounts(snaps)) {
		if !covered[a.ConnectorID+"|"+a.Service] {
			out = append(out, a)
		}
	}
	return out, nil
}

// sumAccounts folds a connector's per-account rows into one row per service
// and day, the series the anomaly rule reads: an organization connector holds
// many accounts per service and day, and each would otherwise be a separate
// point in one series.
func sumAccounts(snaps []CostSnapshot) []CostSnapshot {
	type key struct {
		connector, service string
		day                time.Time
	}
	idx := map[key]int{}
	var out []CostSnapshot
	for _, s := range snaps {
		k := key{s.ConnectorID, s.Service, s.PeriodDate}
		if i, ok := idx[k]; ok {
			out[i].CostUSD += s.CostUSD
			continue
		}
		idx[k] = len(out)
		s.AccountID = ""
		out = append(out, s)
	}
	return out
}

// detectResourceAnomalies compares each service's latest day's cost against
// the mean and standard deviation of its earlier days. The latest day is not
// part of its own baseline, and a service needs at least two earlier days.
// Thresholds tighten as the baseline grows (fewer points: more sigmas and a
// larger minimum dollar delta). Results are sorted by connector, then service.
func detectResourceAnomalies(snapshots []CostSnapshot) []CostAnomaly {
	type series struct {
		connectorID, service string
		points               []CostSnapshot
	}
	byService := make(map[string]*series)
	for _, s := range snapshots {
		key := s.ConnectorID + "|" + s.Service
		if byService[key] == nil {
			byService[key] = &series{connectorID: s.ConnectorID, service: s.Service}
		}
		byService[key].points = append(byService[key].points, s)
	}

	var anomalies []CostAnomaly
	for _, sr := range byService {
		latestIdx := 0
		for i, p := range sr.points {
			if p.PeriodDate.After(sr.points[latestIdx].PeriodDate) {
				latestIdx = i
			}
		}
		latest := sr.points[latestIdx]
		baseline := make([]float64, 0, len(sr.points)-1)
		for i, p := range sr.points {
			if i != latestIdx && p.PeriodDate.Before(latest.PeriodDate) {
				baseline = append(baseline, p.CostUSD)
			}
		}
		n := len(baseline)
		if n < 2 {
			continue
		}
		var sum float64
		for _, v := range baseline {
			sum += v
		}
		mean := sum / float64(n)
		var variance float64
		for _, v := range baseline {
			d := v - mean
			variance += d * d
		}
		stddev := math.Sqrt(variance / float64(n))

		var sigmaMultiplier, minDelta float64
		switch {
		case n <= 3:
			sigmaMultiplier, minDelta = 5.0, 5.0
		case n <= 7:
			sigmaMultiplier, minDelta = 4.0, 3.0
		case n <= 14:
			sigmaMultiplier, minDelta = 3.5, 2.0
		default:
			sigmaMultiplier, minDelta = 3.0, 1.0
		}

		delta := latest.CostUSD - mean
		if latest.CostUSD > mean+sigmaMultiplier*stddev && delta >= minDelta {
			anomalies = append(anomalies, CostAnomaly{
				ConnectorID:   sr.connectorID,
				Service:       sr.service,
				LatestCostUSD: latest.CostUSD,
				RollingAvgUSD: mean,
				DeltaUSD:      delta,
				PeriodDate:    latest.PeriodDate,
			})
		}
	}
	slices.SortFunc(anomalies, func(a, b CostAnomaly) int {
		return cmp.Or(strings.Compare(a.ConnectorID, b.ConnectorID), strings.Compare(a.Service, b.Service))
	})
	return anomalies
}
