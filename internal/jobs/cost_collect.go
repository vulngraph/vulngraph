package jobs

import (
	"context"
	"fmt"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/riverqueue/river"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// costCollectInterval is the cadence. costCollectFreshness is how recent a
// stored collection must be for a run to skip that connector: the job runs on
// every worker boot (RunOnStart), and every Cost Explorer request is billed by
// AWS ($0.01 each), so a restart storm must not re-pull what was just pulled.
// It is shorter than the interval so the previous scheduled run never
// suppresses the next one.
const (
	costCollectInterval  = 6 * time.Hour
	costCollectFreshness = 5 * time.Hour
	// costCollectPerConnector bounds one connector's AssumeRole + Cost Explorer
	// call, so one hanging account cannot hold the job past its timeout.
	costCollectPerConnector = 2 * time.Minute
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

// InsertOpts: the feeds lane carries the other light periodic ticks; this is
// one AssumeRole and one Cost Explorer call per AWS connector. MaxAttempts 2 —
// the next tick is the real retry, and every attempt is billed.
func (CostCollectArgs) InsertOpts() river.InsertOpts {
	return periodicSingletonOpts(queueFeeds, 2)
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
}

// CostCollectDeps wires cost collection. A nil *CostCollectDeps in Deps means
// collection is switched off (COST_COLLECT_DISABLED or OFFLINE_MODE): the job
// stays scheduled and makes no AWS call.
type CostCollectDeps struct {
	Connectors CostConnectors
	Costs      CostCollector
	// AWSConfig builds a connector's AWS config from its decrypted config map
	// (aws.BaseConfig).
	AWSConfig func(ctx context.Context, cfg map[string]string) (awssdk.Config, error)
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
	return 15 * time.Minute
}

func (w *CostCollectWorker) Work(ctx context.Context, _ *river.Job[CostCollectArgs]) error {
	if w.deps == nil {
		log.FromContext(ctx).Warn().Msg("cost collect: disabled by COST_COLLECT_DISABLED or OFFLINE_MODE; no Cost Explorer calls will be made and cost panels stay empty")
		return nil
	}
	connectors, err := w.deps.Connectors.List(ctx, true)
	if err != nil {
		w.metrics.ObserveCostCollect("connector_list_error")
		log.FromContext(ctx).Error().Err(err).Msg("cost collect: connector list failed; no cost data will be collected this cycle")
		return fmt.Errorf("cost_collect: %w", err)
	}
	fresh := w.recentlyCollected(ctx, time.Now())
	attempted := 0
	for _, c := range connectors {
		if c.Type != connector.TypeAWS {
			continue
		}
		attempted++
		if fresh[c.ID] {
			w.metrics.ObserveCostCollect("recently_collected")
			log.FromContext(ctx).Debug().Str("connector_id", c.ID).
				Msg("cost collect: collected within the freshness window; skipped")
			continue
		}
		w.collectOne(ctx, c.ID)
	}
	if attempted == 0 {
		w.metrics.ObserveCostCollect("no_aws_connectors")
		log.FromContext(ctx).Info().Msg("cost collect: no enabled AWS connectors; nothing to collect")
	}
	return nil
}

// collectOne collects one connector and reports its outcome. A failure here is
// that connector's, so it is recorded rather than failing the job: a retry
// would re-bill every other connector.
func (w *CostCollectWorker) collectOne(ctx context.Context, connectorID string) {
	ctx, cancel := context.WithTimeout(ctx, costCollectPerConnector)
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
	w.metrics.ObserveCostCollect(st.Outcome)
	switch {
	case costdata.IsPermissionDenied(err):
		logger.Error().Err(err).
			Str("connector_id", connectorID).Str("account_id", accountID).
			Str("required_permission", costdata.RequiredIAMPermission).
			Msg("cost collect: AWS denied Cost Explorer; grant the permission to the connector role or cost panels stay empty")
	case costdata.IsCredentialError(err):
		logger.Error().Err(err).
			Str("connector_id", connectorID).Str("account_id", accountID).
			Msg("cost collect: could not obtain AWS credentials for the connector; check the worker identity and the connector role's trust policy (Cost Explorer permissions were not evaluated)")
	case err != nil:
		logger.Error().Err(err).
			Str("connector_id", connectorID).Str("outcome", st.Outcome).
			Msg("cost collect failed")
	case st.Outcome == costdata.OutcomeEmpty:
		logger.Warn().
			Str("connector_id", connectorID).Str("account_id", accountID).
			Msg("cost collect: Cost Explorer returned zero cost entries; nothing stored")
	default:
		w.metrics.ObserveCostCollectSuccess(connectorID, float64(time.Now().Unix()), st.Fetched)
		logger.Info().
			Str("connector_id", connectorID).Int("snapshots", st.Fetched).
			Msg("cost collect ok")
	}
}

// configError reports a connector whose config never produced an AWS config,
// so Collect was never reached.
func (w *CostCollectWorker) configError(ctx context.Context, st costdata.CollectStatus, cause error) {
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

// recentlyCollected returns, per connector, whether cost data was stored within
// costCollectFreshness of now. A status read failure returns nil: collecting
// twice costs cents, skipping on a guess costs the data.
func (w *CostCollectWorker) recentlyCollected(ctx context.Context, now time.Time) map[string]bool {
	statuses, err := w.deps.Costs.Statuses(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("cost collect: stored collection times unreadable; collecting every connector this cycle")
		return nil
	}
	fresh := map[string]bool{}
	for _, st := range statuses {
		if !st.LastCollectedAt.IsZero() && now.Sub(st.LastCollectedAt) < costCollectFreshness {
			fresh[st.ConnectorID] = true
		}
	}
	return fresh
}
