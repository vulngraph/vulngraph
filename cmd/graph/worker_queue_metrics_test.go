package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/queuemetrics"
)

// The defaults (Compose, Helm, local) must make no AWS call: the CloudWatch
// client is built only when QUEUE_METRICS_CLOUDWATCH_NAMESPACE is set.
func TestQueueMetricsWithNothingConfiguredMakesNoAWSCalls(t *testing.T) {
	refuse := func(context.Context) (queuemetrics.CloudWatchAPI, error) {
		t.Fatal("no AWS client may be built without QUEUE_METRICS_CLOUDWATCH_NAMESPACE")
		return nil, nil
	}
	p, err := queueMetricsPublisher(t.Context(), envMap(nil), nil, obs.New(), refuse)
	require.NoError(t, err)
	require.Nil(t, p, "nothing reads the values, so nothing runs")

	p, err = queueMetricsPublisher(t.Context(), envMap(map[string]string{"METRICS_PORT": "9090", "AWS_REGION": "us-east-1"}), nil, obs.New(), refuse)
	require.NoError(t, err)
	require.NotNil(t, p, "Prometheus alone still gets the reading")

	p, err = queueMetricsPublisher(t.Context(), envMap(map[string]string{"QUEUE_METRICS_CLOUDWATCH_NAMESPACE": "  "}), nil, obs.New(), refuse)
	require.NoError(t, err)
	require.Nil(t, p)
}

func TestQueueMetricsNamespaceBuildsTheCloudWatchClient(t *testing.T) {
	built := 0
	newCloud := func(context.Context) (queuemetrics.CloudWatchAPI, error) { built++; return nil, nil }
	p, err := queueMetricsPublisher(t.Context(), envMap(map[string]string{"QUEUE_METRICS_CLOUDWATCH_NAMESPACE": "Vulngraph/Jobs"}), nil, obs.New(), newCloud)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.Equal(t, 1, built)

	failing := func(context.Context) (queuemetrics.CloudWatchAPI, error) { return nil, errors.New("no region") }
	_, err = queueMetricsPublisher(t.Context(), envMap(map[string]string{"QUEUE_METRICS_CLOUDWATCH_NAMESPACE": "Vulngraph/Jobs"}), nil, obs.New(), failing)
	require.Error(t, err, "a configured namespace that cannot be served fails the boot, never runs blind")
}

func TestOnlyTheQueueMetricsRoleStartsThePublisher(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	env := envMap(map[string]string{"QUEUE_METRICS_CLOUDWATCH_NAMESPACE": "Vulngraph/Jobs"})
	require.NoError(t, startQueueMonitors(ctx, "serve", env, nil, obs.New()), "another role never builds a client")
	require.Equal(t, "worker", queueMetricsRole)
}
