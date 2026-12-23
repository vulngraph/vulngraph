package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
)

type fakeCostConnectors struct {
	list    []connector.Connector
	listErr error
	configs map[string]map[string]string
	getErr  map[string]error
	gets    []string
}

func (f *fakeCostConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	return f.list, f.listErr
}

// Get fails on a done context, as the real config read does.
func (f *fakeCostConnectors) Get(ctx context.Context, id string) (connector.Connector, error) {
	f.gets = append(f.gets, id)
	if err := ctx.Err(); err != nil {
		return connector.Connector{}, err
	}
	if err := f.getErr[id]; err != nil {
		return connector.Connector{}, err
	}
	return connector.Connector{ID: id, Type: connector.TypeAWS, Config: f.configs[id]}, nil
}

type collectCall struct{ connectorID, accountID string }

type fakeCostCollector struct {
	statuses    []costdata.CollectStatus
	statusesErr error
	results     map[string]error
	// outcomes overrides the classified outcome, for a Collect that returns an
	// outcome together with a status-write error.
	outcomes     map[string]string
	collected    []collectCall
	recorded     []costdata.CollectStatus
	notAttempted []string
	runs         []bool
	// onCollect runs inside Collect, e.g. to cancel the run mid-way.
	onCollect func()
}

func (f *fakeCostCollector) Statuses(context.Context) ([]costdata.CollectStatus, error) {
	return f.statuses, f.statusesErr
}

func (f *fakeCostCollector) Collect(_ context.Context, connectorID, accountID string, _ awssdk.Config) (costdata.CollectStatus, error) {
	f.collected = append(f.collected, collectCall{connectorID, accountID})
	if f.onCollect != nil {
		f.onCollect()
	}
	err := f.results[connectorID]
	st := costdata.CollectStatus{ConnectorID: connectorID, AccountID: accountID, Outcome: costdata.ClassifyCollectError(err)}
	if o, ok := f.outcomes[connectorID]; ok {
		st.Outcome = o
	}
	if st.Outcome == costdata.OutcomeOK {
		st.Fetched = 30
	}
	return st, err
}

func (f *fakeCostCollector) RecordNotAttempted(_ context.Context, ids []string) error {
	f.notAttempted = append(f.notAttempted, ids...)
	return nil
}

func (f *fakeCostCollector) RecordRun(_ context.Context, enabled bool) error {
	f.runs = append(f.runs, enabled)
	return nil
}

func (f *fakeCostCollector) RecordStatus(_ context.Context, st costdata.CollectStatus) error {
	f.recorded = append(f.recorded, st)
	return nil
}

type fakeCostMetrics struct {
	outcomes  []string
	successes []string
}

func (f *fakeCostMetrics) ObserveCostCollect(outcome string) {
	f.outcomes = append(f.outcomes, outcome)
}
func (f *fakeCostMetrics) ObserveCostCollectSuccess(id string, _ float64, _ int) {
	f.successes = append(f.successes, id)
}

func okAWSConfig(context.Context, map[string]string) (awssdk.Config, error) {
	return awssdk.Config{Region: "us-east-1"}, nil
}

func newCostWorker(conns *fakeCostConnectors, costs *fakeCostCollector, m *fakeCostMetrics,
	awsCfg func(context.Context, map[string]string) (awssdk.Config, error),
) *CostCollectWorker {
	return &CostCollectWorker{
		deps:    &CostCollectDeps{Enabled: true, Connectors: conns, Costs: costs, AWSConfig: awsCfg},
		metrics: m,
	}
}

// The live failure: the STS AssumeRole denial reached the Cost page as
// credential_error for every connector. Each connector must end in exactly one
// outcome metric, and the account must be the AWS account, never the
// connector's UUID.
func TestCostCollectWorker_EveryConnectorEndsInOneOutcome(t *testing.T) {
	assumeDenied := errors.New("operation error Cost Explorer: GetCostAndUsage, get identity: get credentials: " +
		"failed to refresh cached credentials, operation error STS: AssumeRole, api error AccessDenied")
	conns := &fakeCostConnectors{
		list: []connector.Connector{
			{ID: "11111111-aaaa-4bbb-8ccc-000000000001", Type: connector.TypeAWS},
			{ID: "11111111-aaaa-4bbb-8ccc-000000000002", Type: connector.TypeAWS},
			{ID: "11111111-aaaa-4bbb-8ccc-000000000003", Type: connector.TypeAWS},
			{ID: "11111111-aaaa-4bbb-8ccc-000000000004", Type: connector.TypeAWS},
			{ID: "gcp-1", Type: "gcp"},
		},
		configs: map[string]map[string]string{
			"11111111-aaaa-4bbb-8ccc-000000000001": {"region": "us-east-1", "role_arn": "arn:aws:iam::463754717262:role/GraphReadOnly"},
			"11111111-aaaa-4bbb-8ccc-000000000002": {"region": "us-east-1", "account_id": "237124340075", "role_arn": "arn:aws:iam::237124340075:role/GraphReadOnly"},
			"11111111-aaaa-4bbb-8ccc-000000000003": {"region": "us-east-1", "aws_access_key_id": "AKIAEXAMPLE"},
		},
		getErr: map[string]error{"11111111-aaaa-4bbb-8ccc-000000000004": errors.New("decrypt failed")},
	}
	costs := &fakeCostCollector{results: map[string]error{"11111111-aaaa-4bbb-8ccc-000000000002": assumeDenied}}
	m := &fakeCostMetrics{}

	require.NoError(t, newCostWorker(conns, costs, m, okAWSConfig).Work(context.Background(), nil))

	require.Equal(t, []collectCall{
		{"11111111-aaaa-4bbb-8ccc-000000000001", "463754717262"},
		{"11111111-aaaa-4bbb-8ccc-000000000002", "237124340075"},
		{"11111111-aaaa-4bbb-8ccc-000000000003", ""},
	}, costs.collected, "the account comes from the config or the role ARN, else it is unknown (\"\")")
	require.Equal(t, []string{
		costdata.OutcomeOK, costdata.OutcomeCredentialError, costdata.OutcomeOK, costdata.OutcomeConfigError,
	}, m.outcomes, "one outcome per AWS connector; the GCP connector is not attempted")
	require.Equal(t, []string{"11111111-aaaa-4bbb-8ccc-000000000001", "11111111-aaaa-4bbb-8ccc-000000000003"}, m.successes)
	require.Len(t, costs.recorded, 1, "the config error, which never reached Collect, is stored")
	require.Equal(t, costdata.OutcomeConfigError, costs.recorded[0].Outcome)
	require.Empty(t, costs.recorded[0].AccountID, "no config was read, so the account is unknown")
}

// The connector list carries no config by design, so the job must decrypt each
// connector's config before reading region or account from it.
func TestCostCollectWorker_DecryptsConfigBeforeUse(t *testing.T) {
	conns := &fakeCostConnectors{
		list:    []connector.Connector{{ID: "c-1", Type: connector.TypeAWS}},
		configs: map[string]map[string]string{"c-1": {"region": "eu-west-1"}},
	}
	var seen map[string]string
	awsCfg := func(_ context.Context, cfg map[string]string) (awssdk.Config, error) {
		seen = cfg
		return awssdk.Config{}, errors.New("baseConfig: role_arn or aws_access_key_id is required")
	}
	costs := &fakeCostCollector{}
	m := &fakeCostMetrics{}

	require.NoError(t, newCostWorker(conns, costs, m, awsCfg).Work(context.Background(), nil))
	require.Equal(t, []string{"c-1"}, conns.gets)
	require.Equal(t, "eu-west-1", seen["region"])
	require.Empty(t, costs.collected)
	require.Equal(t, []string{costdata.OutcomeConfigError}, m.outcomes)
	require.Len(t, costs.recorded, 1)
	require.Equal(t, costdata.OutcomeConfigError, costs.recorded[0].Outcome)
}

// A connector collected inside the freshness window is skipped (and counted);
// an older one, or one with unreadable freshness, is collected.
func TestCostCollectWorker_SkipsRecentlyCollected(t *testing.T) {
	now := time.Now()
	conns := &fakeCostConnectors{list: []connector.Connector{
		{ID: "fresh", Type: connector.TypeAWS}, {ID: "stale", Type: connector.TypeAWS},
	}}
	costs := &fakeCostCollector{statuses: []costdata.CollectStatus{
		{ConnectorID: "fresh", LastCollectedAt: now.Add(-time.Hour)},
		{ConnectorID: "stale", LastCollectedAt: now.Add(-costCollectFreshness - time.Minute)},
	}}
	m := &fakeCostMetrics{}
	require.NoError(t, newCostWorker(conns, costs, m, okAWSConfig).Work(context.Background(), nil))
	require.Equal(t, []collectCall{{"stale", ""}}, costs.collected)
	require.Equal(t, []string{"recently_collected", costdata.OutcomeOK}, m.outcomes)

	unreadable := &fakeCostCollector{statusesErr: errors.New("pg down")}
	require.NoError(t, newCostWorker(conns, unreadable, &fakeCostMetrics{}, okAWSConfig).Work(context.Background(), nil))
	require.Len(t, unreadable.collected, 2, "unknown freshness collects every connector")
}

// A failed connector list fails the job (River retries it) and is counted, so
// the cycle is not silently skipped.
func TestCostCollectWorker_ListFailureIsCountedAndReturned(t *testing.T) {
	m := &fakeCostMetrics{}
	err := newCostWorker(&fakeCostConnectors{listErr: errors.New("pg down")}, &fakeCostCollector{}, m, okAWSConfig).
		Work(context.Background(), nil)
	require.ErrorContains(t, err, "pg down")
	require.Equal(t, []string{"connector_list_error"}, m.outcomes)
}

func TestCostCollectWorker_NoAWSConnectorsIsCounted(t *testing.T) {
	m := &fakeCostMetrics{}
	conns := &fakeCostConnectors{list: []connector.Connector{{ID: "gcp-1", Type: "gcp"}}}
	require.NoError(t, newCostWorker(conns, &fakeCostCollector{}, m, okAWSConfig).Work(context.Background(), nil))
	require.Equal(t, []string{"no_aws_connectors"}, m.outcomes)
}

// Switched off, the run records that collection is off (so the Cost page can
// say so), reads no connector and makes no AWS call.
func TestCostCollectWorker_DisabledRecordsItAndMakesNoCall(t *testing.T) {
	m := &fakeCostMetrics{}
	conns := &fakeCostConnectors{listErr: errors.New("must not be listed")}
	costs := &fakeCostCollector{}
	w := &CostCollectWorker{deps: &CostCollectDeps{Enabled: false, Connectors: conns, Costs: costs}, metrics: m}
	require.NoError(t, w.Work(context.Background(), nil))
	require.Equal(t, []bool{false}, costs.runs)
	require.Empty(t, m.outcomes)
	require.Empty(t, costs.collected)

	require.NoError(t, newCostWorker(&fakeCostConnectors{}, costs, m, okAWSConfig).Work(context.Background(), nil))
	require.Equal(t, []bool{false, true}, costs.runs)
}

// A billed attempt (any answered Cost Explorer call) counts toward the
// freshness skip even when it stored nothing; an unbilled failure does not.
func TestCostCollectWorker_SkipsRecentlyBilledAttempts(t *testing.T) {
	now := time.Now()
	conns := &fakeCostConnectors{list: []connector.Connector{
		{ID: "empty", Type: connector.TypeAWS}, {ID: "api", Type: connector.TypeAWS},
		{ID: "denied", Type: connector.TypeAWS}, {ID: "old-empty", Type: connector.TypeAWS},
	}}
	costs := &fakeCostCollector{statuses: []costdata.CollectStatus{
		{ConnectorID: "empty", Outcome: costdata.OutcomeEmpty, AttemptAt: now.Add(-time.Hour)},
		{ConnectorID: "api", Outcome: costdata.OutcomeAPIError, AttemptAt: now.Add(-time.Hour)},
		{ConnectorID: "denied", Outcome: costdata.OutcomePermissionDenied, AttemptAt: now.Add(-time.Hour)},
		{ConnectorID: "old-empty", Outcome: costdata.OutcomeEmpty, AttemptAt: now.Add(-costCollectFreshness - time.Minute)},
	}}
	require.NoError(t, newCostWorker(conns, costs, &fakeCostMetrics{}, okAWSConfig).Work(context.Background(), nil))
	require.Equal(t, []collectCall{{"old-empty", ""}, {"denied", ""}}, costs.collected,
		"unbilled and stale attempts are collected, oldest attempt first")
}

// The connector list is ordered by type and name, so without reordering the
// same tail would lose every run whose budget ran out. Never-attempted
// connectors go first, then the oldest attempt.
func TestCostCollectWorker_LeastRecentlyAttemptedFirst(t *testing.T) {
	now := time.Now()
	conns := &fakeCostConnectors{list: []connector.Connector{
		{ID: "a-recent", Type: connector.TypeAWS}, {ID: "b-never", Type: connector.TypeAWS}, {ID: "c-old", Type: connector.TypeAWS},
	}}
	costs := &fakeCostCollector{statuses: []costdata.CollectStatus{
		{ConnectorID: "a-recent", Outcome: costdata.OutcomeCredentialError, AttemptAt: now.Add(-time.Minute)},
		{ConnectorID: "c-old", Outcome: costdata.OutcomeNotAttempted, AttemptAt: now.Add(-48 * time.Hour)},
	}}
	require.NoError(t, newCostWorker(conns, costs, &fakeCostMetrics{}, okAWSConfig).Work(context.Background(), nil))
	require.Equal(t, []collectCall{{"b-never", ""}, {"c-old", ""}, {"a-recent", ""}}, costs.collected)
}

// A run whose budget is spent stops before the next connector rather than
// starting it on a dead context (which read as config_error): the rest are
// recorded as not attempted, counted, and no AWS call is made for them.
func TestCostCollectWorker_SpentBudgetRecordsTheRestAsNotAttempted(t *testing.T) {
	conns := &fakeCostConnectors{list: []connector.Connector{
		{ID: "c-1", Type: connector.TypeAWS}, {ID: "c-2", Type: connector.TypeAWS},
	}}
	costs := &fakeCostCollector{}
	m := &fakeCostMetrics{}
	ctx, cancel := context.WithTimeout(context.Background(), costCollectPerConnector-time.Second)
	defer cancel()
	require.NoError(t, newCostWorker(conns, costs, m, okAWSConfig).Work(ctx, nil))
	require.Empty(t, conns.gets, "no connector was started")
	require.Empty(t, costs.collected)
	require.Empty(t, costs.recorded, "not a config error")
	require.Equal(t, []string{"c-1", "c-2"}, costs.notAttempted)
	require.Equal(t, []string{costdata.OutcomeNotAttempted, costdata.OutcomeNotAttempted}, m.outcomes)
}

// The job budget fits at least eight connectors at the full per-connector
// budget, the per-connector budget covers one slow Cost Explorer read, and the
// whole run stays under River's rescue age so it is never run twice at once.
func TestCostCollectBudgets(t *testing.T) {
	require.GreaterOrEqual(t, costCollectPerConnector, 5*time.Minute+time.Minute)
	require.GreaterOrEqual(t, costCollectTimeout, 8*costCollectPerConnector)
	require.Less(t, costCollectTimeout, capacityRescueAfter)
	require.Equal(t, costCollectTimeout, (&CostCollectWorker{}).Timeout(nil))
	require.Equal(t, costWorkers, queueWorkerCounts[queueCost])
	require.NotEqual(t, queueFeeds, CostCollectArgs{}.InsertOpts().Queue, "a 50-minute run must not hold the feeds lane")
}

// Snapshots stored but the status write failed: the rows were written, so the
// rows-written counter must move, or the stores-nothing alert fires falsely.
func TestCostCollectWorker_OKWithUnrecordedStatusStillCountsRows(t *testing.T) {
	conns := &fakeCostConnectors{list: []connector.Connector{{ID: "c-1", Type: connector.TypeAWS}}}
	costs := &fakeCostCollector{
		results:  map[string]error{"c-1": errors.New("Collect: save collection status: pg down")},
		outcomes: map[string]string{"c-1": costdata.OutcomeOK},
	}
	m := &fakeCostMetrics{}
	require.NoError(t, newCostWorker(conns, costs, m, okAWSConfig).Work(context.Background(), nil))
	require.Equal(t, []string{costdata.OutcomeOK}, m.outcomes)
	require.Equal(t, []string{"c-1"}, m.successes)
}

// A Cost Explorer denial is only actionable when the log names the permission
// to grant, and a credential failure when it points at the role trust rather
// than at Cost Explorer.
func TestCostCollectWorker_LogsNameTheFix(t *testing.T) {
	conns := &fakeCostConnectors{list: []connector.Connector{
		{ID: "denied", Type: connector.TypeAWS}, {ID: "untrusted", Type: connector.TypeAWS},
	}}
	costs := &fakeCostCollector{results: map[string]error{
		"denied":    errors.New("operation error Cost Explorer: GetCostAndUsage, api error AccessDeniedException: not authorized"),
		"untrusted": errors.New("get credentials: failed to refresh cached credentials, operation error STS: AssumeRole, api error AccessDenied"),
	}}
	out := captureLog(t, func() {
		require.NoError(t, newCostWorker(conns, costs, &fakeCostMetrics{}, okAWSConfig).Work(context.Background(), nil))
	})
	require.Contains(t, out, `"required_permission":"ce:GetCostAndUsage"`)
	require.Contains(t, out, "trust policy")
}

// A deploy cancels the run after its soft stop. The loop stops there and the
// remaining connectors keep their status: started on the dead context, their
// config read would fail and be recorded as a false config_error.
func TestCostCollectWorker_CancelledRunLeavesTheRestUntouched(t *testing.T) {
	conns := &fakeCostConnectors{list: []connector.Connector{
		{ID: "c-1", Type: connector.TypeAWS}, {ID: "c-2", Type: connector.TypeAWS}, {ID: "c-3", Type: connector.TypeAWS},
	}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	costs := &fakeCostCollector{onCollect: cancel}
	m := &fakeCostMetrics{}

	err := newCostWorker(conns, costs, m, okAWSConfig).Work(ctx, nil)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, []string{"c-1"}, conns.gets, "no connector is started after the cancel")
	require.Empty(t, costs.recorded, "nothing is recorded as a config error")
	require.Empty(t, costs.notAttempted, "the remaining connectors are left untouched")
	require.Equal(t, []string{costdata.OutcomeOK}, m.outcomes)
}

// A context error is never a config error, wherever it surfaces: a config read
// cut off by cancellation, and a Cost Explorer call cancelled mid-way (which
// returns no outcome), leave the stored status and the metric alone.
func TestCostCollectWorker_ContextErrorIsNeverAConfigError(t *testing.T) {
	conns := &fakeCostConnectors{}
	costs := &fakeCostCollector{}
	m := &fakeCostMetrics{}
	w := newCostWorker(conns, costs, m, okAWSConfig)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.collectOne(ctx, "c-1")
	require.Equal(t, []string{"c-1"}, conns.gets)
	require.Empty(t, costs.recorded)
	require.Empty(t, m.outcomes)

	cancelled := &fakeCostCollector{
		results:  map[string]error{"c-2": context.Canceled},
		outcomes: map[string]string{"c-2": ""},
	}
	m = &fakeCostMetrics{}
	newCostWorker(&fakeCostConnectors{}, cancelled, m, okAWSConfig).collectOne(context.Background(), "c-2")
	require.Len(t, cancelled.collected, 1)
	require.Empty(t, m.outcomes, "no outcome was classified, so none is counted")
}

// A config read that runs out this connector's budget (the run itself still
// alive) is recorded, so the Cost page never shows the previous outcome as
// current and the attempt time moves.
func TestCostCollectWorker_ConfigReadTimeoutIsRecorded(t *testing.T) {
	conns := &fakeCostConnectors{}
	costs := &fakeCostCollector{}
	m := &fakeCostMetrics{}
	w := newCostWorker(conns, costs, m, okAWSConfig)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	w.collectOne(ctx, "c-1")
	require.Len(t, costs.recorded, 1)
	require.Equal(t, costdata.OutcomeConfigError, costs.recorded[0].Outcome)
}
