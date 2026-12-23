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

func (f *fakeCostConnectors) Get(_ context.Context, id string) (connector.Connector, error) {
	f.gets = append(f.gets, id)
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
	collected   []collectCall
	recorded    []costdata.CollectStatus
}

func (f *fakeCostCollector) Statuses(context.Context) ([]costdata.CollectStatus, error) {
	return f.statuses, f.statusesErr
}

func (f *fakeCostCollector) Collect(_ context.Context, connectorID, accountID string, _ awssdk.Config) (costdata.CollectStatus, error) {
	f.collected = append(f.collected, collectCall{connectorID, accountID})
	err := f.results[connectorID]
	st := costdata.CollectStatus{ConnectorID: connectorID, AccountID: accountID, Outcome: costdata.ClassifyCollectError(err)}
	if err == nil {
		st.Fetched = 30
	}
	return st, err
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
		deps:    &CostCollectDeps{Connectors: conns, Costs: costs, AWSConfig: awsCfg},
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

// Switched off (nil deps): no connector is read and no AWS call is made.
func TestCostCollectWorker_DisabledMakesNoCall(t *testing.T) {
	m := &fakeCostMetrics{}
	require.NoError(t, (&CostCollectWorker{metrics: m}).Work(context.Background(), nil))
	require.Empty(t, m.outcomes)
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
