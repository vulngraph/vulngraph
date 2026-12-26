package jobs

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// costCollectInterval is the cadence. costCollectFreshness is how recent a
// connector's last billed attempt must be for a run to skip it: the job runs
// after every worker boot and leader election (RunOnStart), and AWS bills every
// Cost Explorer request ($0.01) whatever it answered, so a restart storm must
// not pay for the same pull again. It is shorter than the interval so the
// previous scheduled run never suppresses the next one.
const (
	costCollectInterval  = 6 * time.Hour
	costCollectFreshness = 5 * time.Hour
	// costCollectPerConnector bounds one connector's AssumeRole and Cost
	// Explorer pages. It is above the collector's 5-minute slow-read window
	// (aws.slowReadTimeout), so a slow but healthy GetCostAndUsage completes.
	costCollectPerConnector = 6 * time.Minute
	// costCollectTimeout is one run's budget: eight connectors at the full
	// per-connector budget, under River's 1-hour rescue age (capacityRescueAfter)
	// so a long run is never rescued and run twice. Connectors the budget does
	// not reach are recorded as not attempted and go first next run.
	costCollectTimeout = 50 * time.Minute

	// queueCost is cost collection's own lane: a run may take up to its
	// 50-minute timeout, and on the feeds lane it would hold up KEV, EPSS and
	// the suppression-expiry notice behind it.
	queueCost = "cost"
	// costWorkers: one collection run at a time, so AWS is never billed twice
	// for the same pull.
	costWorkers = 1
)

// CostCollectArgs pulls the last 30 days of AWS Cost Explorer data for every
// enabled AWS connector.
//
// It runs in the worker, not serve, because the worker task identity is the one
// each connector's read-only role trusts: the sync already assumes the same
// role_arn from here. Serve's identity is deliberately not trusted by those
// roles, so collecting from serve failed AssumeRole for every connector.
type CostCollectArgs struct{}

func (CostCollectArgs) Kind() string { return "cost_collect" }

// InsertOpts: cost collection has its own lane, because one run can take most
// of an hour and the feeds lane's single worker also carries KEV, EPSS and the
// suppression-expiry notice. MaxAttempts 2: the next tick is the real retry,
// and every attempt is billed.
func (CostCollectArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueCost, 2)
}

// CostConnectors lists the connectors to collect for and decrypts one's
// config. *connector.Service implements it.
type CostConnectors interface {
	List(ctx context.Context, enabledOnly bool) ([]connector.Connector, error)
	Get(ctx context.Context, id string) (connector.Connector, error)
}

// CostCollector pulls and stores cost data and every attempt's outcome.
// *costdata.Service implements it.
type CostCollector interface {
	Statuses(ctx context.Context) ([]costdata.CollectStatus, error)
	Collect(ctx context.Context, connectorID, accountID string, awsCfg awssdk.Config) (costdata.CollectStatus, error)
	RecordStatus(ctx context.Context, st costdata.CollectStatus) error
	RecordNotAttempted(ctx context.Context, connectorIDs []string) error
	RecordRun(ctx context.Context, enabled bool) error
}

// CostCollectDeps wires cost collection. Enabled false (COST_COLLECT_DISABLED
// or OFFLINE_MODE) keeps the job scheduled: it records that collection is off,
// so serve can say so, and makes no AWS call.
type CostCollectDeps struct {
	Enabled    bool
	Connectors CostConnectors
	Costs      CostCollector
	// AWSConfig builds a connector's AWS config from its decrypted config map
	// (aws.BaseConfig).
	AWSConfig func(ctx context.Context, cfg map[string]string) (awssdk.Config, error)
	// Security and Findings turn the security spend rules' anomalies into
	// findings after each run (cost_security.go); nil leaves them off.
	Security CostSecurity
	Findings CostSecurityFindings
}

// costCollectMetrics is the slice of *obs.Metrics the job reports through.
type costCollectMetrics interface {
	ObserveCostCollect(outcome string)
	ObserveCostCollectSuccess(connectorID string, unixSeconds float64, rows int)
}

// CostCollectWorker runs one collection pass. Every connector it attempts ends
// in exactly one graph_cost_collect_total outcome, one log line and one stored
// status: SaveSnapshots returns nil for an empty batch, so without all three a
// permission denial, a config skip and a genuine zero would all reach the Cost
// page as the same "no cost anomalies".
type CostCollectWorker struct {
	river.WorkerDefaults[CostCollectArgs]
	deps    *CostCollectDeps
	metrics costCollectMetrics
}

func (w *CostCollectWorker) Timeout(_ *river.Job[CostCollectArgs]) time.Duration {
	return costCollectTimeout
}

func (w *CostCollectWorker) Work(ctx context.Context, _ *river.Job[CostCollectArgs]) error {
	if w.deps == nil {
		// Only a pod that never wired cost collection; the worker always does.
		return nil
	}
	if err := w.deps.Costs.RecordRun(ctx, w.deps.Enabled); err != nil {
		log.FromContext(ctx).Error().Err(err).Msg("cost collect: run state could not be recorded; the Cost page cannot say whether collection is on")
	}
	if !w.deps.Enabled {
		log.FromContext(ctx).Warn().Msg("cost collect: disabled by COST_COLLECT_DISABLED or OFFLINE_MODE; no Cost Explorer calls will be made and cost panels stay empty")
		return nil
	}
	connectors, err := w.deps.Connectors.List(ctx, true)
	if err != nil {
		w.metrics.ObserveCostCollect("connector_list_error")
		log.FromContext(ctx).Error().Err(err).Msg("cost collect: connector list failed; no cost data will be collected this cycle")
		return fmt.Errorf("cost_collect: %w", err)
	}
	if !hasAWS(connectors) {
		w.metrics.ObserveCostCollect("no_aws_connectors")
		log.FromContext(ctx).Info().Msg("cost collect: no enabled AWS connectors; nothing to collect")
		return nil
	}
	statuses := w.storedStatuses(ctx)
	now := time.Now()
	var due []string
	for _, c := range connectors {
		if c.Type != connector.TypeAWS {
			continue
		}
		if recentlyBilled(statuses[c.ID], now) {
			w.metrics.ObserveCostCollect("recently_collected")
			log.FromContext(ctx).Debug().Str("connector_id", c.ID).
				Msg("cost collect: billed within the freshness window; skipped")
			continue
		}
		due = append(due, c.ID)
	}
	leastRecentlyAttemptedFirst(due, statuses)

	deadline, hasDeadline := ctx.Deadline()
	for i, id := range due {
		// A cancelled run (a deploy's SIGTERM, after the soft stop) stops here
		// and leaves the remaining connectors' status as it was: starting them
		// would fail their config read on the dead context and record a false
		// config error.
		if err := ctx.Err(); err != nil {
			log.FromContext(ctx).Warn().Int("connectors", len(due)-i).
				Msg("cost collect: run cancelled; the remaining connectors keep their last status")
			return fmt.Errorf("cost_collect: %w", err)
		}
		if hasDeadline && time.Until(deadline) < costCollectPerConnector {
			w.notAttempted(ctx, due[i:])
			break
		}
		w.collectOne(ctx, id)
	}
	// Every run, collected or skipped as fresh: the rules read what is
	// stored, and recording the same anomalies again is idempotent.
	w.recordSecurityFindings(ctx)
	return nil
}

func hasAWS(connectors []connector.Connector) bool {
	for _, c := range connectors {
		if c.Type == connector.TypeAWS {
			return true
		}
	}
	return false
}

// recentlyBilled reports whether a connector's last billed attempt, or its
// newest stored snapshot, is inside the freshness window.
func recentlyBilled(st costdata.CollectStatus, now time.Time) bool {
	if costdata.Billed(st.Outcome) && !st.AttemptAt.IsZero() && now.Sub(st.AttemptAt) < costCollectFreshness {
		return true
	}
	return !st.LastCollectedAt.IsZero() && now.Sub(st.LastCollectedAt) < costCollectFreshness
}

// leastRecentlyAttemptedFirst orders the run so a connector the budget did
// not reach last time goes first: never attempted, then oldest attempt.
// Without it the connector list's fixed order (type, name) makes the same
// tail lose every run.
func leastRecentlyAttemptedFirst(ids []string, statuses map[string]costdata.CollectStatus) {
	sort.SliceStable(ids, func(i, j int) bool {
		a, b := statuses[ids[i]].AttemptAt, statuses[ids[j]].AttemptAt
		if !a.Equal(b) {
			return a.Before(b)
		}
		return ids[i] < ids[j]
	})
}

// notAttempted records the connectors the run's budget did not reach. They are
// not a config error and not a failure: they keep their last attempt time and
// go first next run.
func (w *CostCollectWorker) notAttempted(ctx context.Context, ids []string) {
	for range ids {
		w.metrics.ObserveCostCollect(costdata.OutcomeNotAttempted)
	}
	logger := log.FromContext(ctx)
	if err := w.deps.Costs.RecordNotAttempted(ctx, ids); err != nil {
		logger.Error().Err(err).Int("connectors", len(ids)).
			Msg("cost collect: not-attempted connectors could not be recorded")
	}
	logger.Warn().Int("connectors", len(ids)).
		Msg("cost collect: the run's time budget ran out; the remaining connectors go first next run")
}

// collectOne collects one connector and reports its outcome. A failure here is
// that connector's, so it is recorded rather than failing the job: a retry
// would re-bill every other connector.
func (w *CostCollectWorker) collectOne(parent context.Context, connectorID string) {
	ctx, cancel := context.WithTimeout(parent, costCollectPerConnector)
	defer cancel()
	logger := log.FromContext(ctx)

	// List returns connectors with Config == nil by design (list callers only
	// need metadata), so every field read here, region included, would be
	// empty. Get decrypts the real config.
	full, err := w.deps.Connectors.Get(ctx, connectorID)
	if err != nil {
		w.configError(ctx, costdata.CollectStatus{ConnectorID: connectorID}, err)
		return
	}
	// "" is unknown: a connector UUID is not an AWS account.
	accountID := aws.ConnectorAccount(full.Config)
	awsCfg, err := w.deps.AWSConfig(ctx, full.Config)
	if err != nil {
		w.configError(ctx, costdata.CollectStatus{ConnectorID: connectorID, AccountID: accountID}, err)
		return
	}
	st, err := w.deps.Costs.Collect(ctx, connectorID, accountID, awsCfg)
	if st.Outcome == "" {
		// Cancelled mid-call: no outcome was classified or stored.
		logger.Warn().Err(err).Str("connector_id", connectorID).
			Msg("cost collect: cancelled during the Cost Explorer call; status left as it was")
		return
	}
	w.metrics.ObserveCostCollect(st.Outcome)
	switch st.Outcome {
	case costdata.OutcomePermissionDenied:
		logger.Error().Err(err).
			Str("connector_id", connectorID).Str("account_id", accountID).
			Str("required_permission", costdata.RequiredIAMPermission).
			Msg("cost collect: AWS denied Cost Explorer; grant the permission to the connector role or cost panels stay empty")
	case costdata.OutcomeCredentialError:
		logger.Error().Err(err).
			Str("connector_id", connectorID).Str("account_id", accountID).
			Msg("cost collect: could not obtain AWS credentials for the connector; check the worker identity and the connector role's trust policy (Cost Explorer permissions were not evaluated)")
	case costdata.OutcomeEmpty:
		logger.Warn().
			Str("connector_id", connectorID).Str("account_id", accountID).
			Msg("cost collect: Cost Explorer returned zero cost entries; nothing stored")
	case costdata.OutcomeOK:
		if st.UsageOutcome != "" && st.UsageOutcome != costdata.OutcomeOK && st.UsageOutcome != costdata.OutcomeEmpty {
			logger.Warn().Str("connector_id", connectorID).Str("usage_outcome", st.UsageOutcome).
				Msg("cost collect: spend stored, but the security usage query did not answer; the security spend rules read this connector as unknown")
		}
		// The snapshots are stored even when the status write failed below, so
		// the rows-written counter must still move.
		w.metrics.ObserveCostCollectSuccess(connectorID, float64(time.Now().Unix()), st.Fetched)
		logger.Info().
			Str("connector_id", connectorID).Int("snapshots", st.Fetched).
			Msg("cost collect ok")
	default:
		logger.Error().Err(err).
			Str("connector_id", connectorID).Str("outcome", st.Outcome).
			Msg("cost collect failed")
	}
	if err != nil && (st.Outcome == costdata.OutcomeOK || st.Outcome == costdata.OutcomeEmpty) {
		logger.Error().Err(err).Str("connector_id", connectorID).
			Msg("cost collect: the outcome could not be recorded; the Cost page will show the previous one")
	}
}

// configError reports a connector whose config never produced an AWS config,
// so Collect was never reached.
//
// A cancelled run (shutdown) says nothing about the config, so it is logged
// and the stored status is left as it was. A read that ran out this
// connector's budget is recorded: leaving the old status would show a stale
// outcome as current, and the attempt time would never move.
func (w *CostCollectWorker) configError(ctx context.Context, st costdata.CollectStatus, cause error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		log.FromContext(ctx).Warn().Err(cause).Str("connector_id", st.ConnectorID).
			Msg("cost collect: connector config read cut off by cancellation; status left as it was")
		return
	}
	w.metrics.ObserveCostCollect(costdata.OutcomeConfigError)
	st.Outcome = costdata.OutcomeConfigError
	logger := log.FromContext(ctx)
	if err := w.deps.Costs.RecordStatus(ctx, st); err != nil {
		logger.Error().Err(err).Str("connector_id", st.ConnectorID).
			Msg("cost collect: config error could not be recorded; the Cost page will not show it")
	}
	logger.Warn().Err(cause).Str("connector_id", st.ConnectorID).
		Msg("cost collect: connector config unusable; skipped")
}

// storedStatuses returns the stored status per connector. A read failure
// returns nil: collecting twice costs cents, skipping on a guess costs the data.
func (w *CostCollectWorker) storedStatuses(ctx context.Context) map[string]costdata.CollectStatus {
	statuses, err := w.deps.Costs.Statuses(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("cost collect: stored collection times unreadable; collecting every connector this cycle")
		return nil
	}
	out := make(map[string]costdata.CollectStatus, len(statuses))
	for _, st := range statuses {
		out[st.ConnectorID] = st
	}
	return out
}
