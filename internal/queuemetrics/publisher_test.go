package queuemetrics

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/internal/jobs/enrichwork"
	"github.com/vulngraph/vulngraph/internal/obs"
)

type fakeCloudWatch struct {
	calls []*cloudwatch.PutMetricDataInput
	err   error
}

func (f *fakeCloudWatch) PutMetricData(_ context.Context, in *cloudwatch.PutMetricDataInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.PutMetricDataOutput, error) {
	f.calls = append(f.calls, in)
	return &cloudwatch.PutMetricDataOutput{}, f.err
}

// sent indexes every datum sent as "Metric" or "Metric/Queue".
func (f *fakeCloudWatch) sent() map[string]types.MetricDatum {
	out := map[string]types.MetricDatum{}
	for _, call := range f.calls {
		for _, d := range call.MetricData {
			key := aws.ToString(d.MetricName)
			for _, dim := range d.Dimensions {
				key += "/" + aws.ToString(dim.Value)
			}
			out[key] = d
		}
	}
	return out
}

var (
	t0      = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	lanesOK = func(context.Context) ([]jobs.LaneStat, error) {
		return []jobs.LaneStat{
			{Queue: "enrich", Available: 40, Running: 10, OldestAvailable: 90 * time.Second},
			{Queue: "respond"},
		}, nil
	}
	// The enrich lane holds 7 rows; a re-score wave nothing has drained holds
	// 3000 older ones, which the enrich lane's series must not carry.
	pendingOK = func(context.Context) (enrichwork.LaneBacklogs, error) {
		return enrichwork.LaneBacklogs{
			Fresh:   enrichwork.Backlog{Rows: 7, OldestAge: 25 * time.Minute, Shards: []enrichwork.ShardBacklog{{Shard: 4, Rows: 7, OldestAge: 25 * time.Minute}}},
			Rescore: enrichwork.Backlog{Rows: 3000, OldestAge: 6 * time.Hour, Shards: []enrichwork.ShardBacklog{{Shard: 4, Rows: 3000, OldestAge: 6 * time.Hour}}},
		}, nil
	}
	lanesDown   = func(context.Context) ([]jobs.LaneStat, error) { return nil, errors.New("connection refused") }
	pendingDown = func(context.Context) (enrichwork.LaneBacklogs, error) {
		return enrichwork.LaneBacklogs{}, errors.New("connection refused")
	}
)

func newTestPublisher(cw CloudWatchAPI, lanes func(context.Context) ([]jobs.LaneStat, error), pending func(context.Context) (enrichwork.LaneBacklogs, error)) (*Publisher, *obs.Metrics, *time.Time) {
	now := t0
	m := obs.New()
	p := New(Config{Lanes: lanes, Pending: pending, Metrics: m, CloudWatch: cw, Namespace: "Vulngraph/Jobs", Now: func() time.Time { return now }})
	return p, m, &now
}

func publishFailures(t *testing.T, m *obs.Metrics) map[string]float64 {
	t.Helper()
	families, err := m.Registry().Gather()
	require.NoError(t, err)
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != "graph_metrics_publish_failures_total" {
			continue
		}
		for _, metric := range f.GetMetric() {
			out[metric.GetLabel()[0].GetValue()] = metric.GetCounter().GetValue()
		}
	}
	return out
}

func TestQueueMetricsPublishesEveryLaneAndThePendingBacklog(t *testing.T) {
	cw := &fakeCloudWatch{}
	p, _, _ := newTestPublisher(cw, lanesOK, pendingOK)
	p.PublishOnce(t.Context())

	require.Len(t, cw.calls, 1)
	require.Equal(t, "Vulngraph/Jobs", aws.ToString(cw.calls[0].Namespace))
	sent := cw.sent()
	require.Len(t, sent, 2*3+4)
	age := sent[MetricQueueOldestAvailable+"/enrich"]
	require.Equal(t, 90.0, aws.ToFloat64(age.Value), "the lane age is its oldest available job's")
	require.Equal(t, types.StandardUnitSeconds, age.Unit)
	require.Equal(t, 40.0, aws.ToFloat64(sent[MetricQueueAvailable+"/enrich"].Value))
	require.Equal(t, 10.0, aws.ToFloat64(sent[MetricQueueRunning+"/enrich"].Value))
	require.Equal(t, types.StandardUnitCount, sent[MetricQueueRunning+"/enrich"].Unit)
	require.Zero(t, aws.ToFloat64(sent[MetricQueueOldestAvailable+"/respond"].Value), "a measured empty lane is 0")
	require.Equal(t, 7.0, aws.ToFloat64(sent[MetricEnrichPendingRows].Value))
	require.Equal(t, 1500.0, aws.ToFloat64(sent[MetricEnrichOldestPending].Value), "the pending age is the oldest admission's")
	require.Equal(t, t0, aws.ToTime(sent[MetricEnrichOldestPending].Timestamp))
	require.Equal(t, 3000.0, aws.ToFloat64(sent[MetricRescorePendingRows].Value), "the wave has series of its own")
	require.Equal(t, 21600.0, aws.ToFloat64(sent[MetricRescoreOldestPending].Value))

	stat, ok := p.LatestPending()
	require.True(t, ok)
	require.Equal(t, 1500.0, stat.OldestSeconds, "the enrich lane's age is not the wave's")
	require.Equal(t, int64(7), stat.Rows)
	require.Equal(t, int64(3000), stat.RescoreRows)
	require.Equal(t, 21600.0, stat.RescoreOldestSeconds)
	require.Equal(t, []obs.EnrichPendingShardStat{{Shard: 4, Rows: 7, OldestSeconds: 1500}}, stat.Shards)
}

// A failed read publishes NOTHING for its series: not a 0, not the previous
// value. CloudWatch then sees missing data and the scaling alarm holds.
func TestQueueMetricsPublishNothingOnReadError(t *testing.T) {
	t.Run("lanes", func(t *testing.T) {
		cw := &fakeCloudWatch{}
		p, m, _ := newTestPublisher(cw, lanesDown, pendingOK)
		p.PublishOnce(t.Context())
		sent := cw.sent()
		require.Len(t, sent, 4, "only the pending backlog was read")
		require.Contains(t, sent, MetricEnrichPendingRows)
		for key := range sent {
			require.NotContains(t, key, "/", "no lane datum may be sent from a failed read: %s", key)
		}
		require.Equal(t, 1.0, publishFailures(t, m)[SourceRiverQueues])
	})
	t.Run("pending", func(t *testing.T) {
		cw := &fakeCloudWatch{}
		p, m, _ := newTestPublisher(cw, lanesOK, pendingOK)
		p.PublishOnce(t.Context())
		p.cfg.Pending = pendingDown
		p.PublishOnce(t.Context())
		require.Len(t, cw.calls, 2)
		for _, d := range cw.calls[1].MetricData {
			require.NotContains(t, []string{MetricEnrichPendingRows, MetricEnrichOldestPending, MetricRescorePendingRows, MetricRescoreOldestPending}, aws.ToString(d.MetricName))
		}
		_, ok := p.LatestPending()
		require.False(t, ok, "Prometheus must drop the pending series, not keep serving the last value")
		require.Equal(t, 1.0, publishFailures(t, m)[SourceEnrichPending])
	})
	t.Run("both", func(t *testing.T) {
		cw := &fakeCloudWatch{}
		p, m, _ := newTestPublisher(cw, lanesDown, pendingDown)
		p.PublishOnce(t.Context())
		require.Empty(t, cw.calls, "nothing read, nothing sent")
		require.Equal(t, map[string]float64{SourceRiverQueues: 1, SourceEnrichPending: 1}, publishFailures(t, m))
	})
}

func TestQueueMetricsCloudWatchFailureIsCounted(t *testing.T) {
	cw := &fakeCloudWatch{err: errors.New("AccessDenied")}
	p, m, _ := newTestPublisher(cw, lanesOK, pendingOK)
	p.PublishOnce(t.Context())
	require.Equal(t, 1.0, publishFailures(t, m)[SourceCloudWatch])
	_, ok := p.LatestPending()
	require.True(t, ok, "a CloudWatch failure does not unmeasure the reading")
}

// With no CloudWatch configured the reading still reaches Prometheus and
// nothing is sent anywhere else.
func TestQueueMetricsWithoutCloudWatchOnlyExportsToPrometheus(t *testing.T) {
	p, _, _ := newTestPublisher(nil, lanesOK, pendingOK)
	p.PublishOnce(t.Context())
	stat, ok := p.LatestPending()
	require.True(t, ok)
	require.Equal(t, int64(7), stat.Rows)
}

// A publisher that stopped reading stops exporting: its last value would
// otherwise read as a steady queue forever.
func TestQueueMetricsStalePendingIsUnknown(t *testing.T) {
	p, _, now := newTestPublisher(nil, lanesOK, pendingOK)
	p.PublishOnce(t.Context())
	*now = t0.Add(staleAfter * defaultInterval)
	_, ok := p.LatestPending()
	require.True(t, ok)
	*now = t0.Add(staleAfter*defaultInterval + time.Second)
	_, ok = p.LatestPending()
	require.False(t, ok)

	fresh, _, _ := newTestPublisher(nil, lanesOK, pendingOK)
	_, ok = fresh.LatestPending()
	require.False(t, ok, "no read yet is unknown")
}

func TestQueueMetricsSplitsAtThePutLimit(t *testing.T) {
	lanes := make([]jobs.LaneStat, 400)
	for i := range lanes {
		lanes[i] = jobs.LaneStat{Queue: string(rune('a'+i%26)) + time.Duration(i).String()}
	}
	cw := &fakeCloudWatch{}
	p, _, _ := newTestPublisher(cw, func(context.Context) ([]jobs.LaneStat, error) { return lanes, nil }, pendingOK)
	p.PublishOnce(t.Context())
	require.Len(t, cw.calls, 2)
	require.Len(t, cw.calls[0].MetricData, maxDatumsPerPut)
	require.Len(t, cw.calls[1].MetricData, 3*400+4-maxDatumsPerPut)
}
