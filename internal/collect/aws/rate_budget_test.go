package aws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// recordingBudget is a collect.RateBudget that grants every call and
// records what was asked of it.
type recordingBudget struct {
	mu     sync.Mutex
	waits  []string
	pauses []string
	deny   error
}

func (b *recordingBudget) Wait(_ context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.waits = append(b.waits, key)
	return b.deny
}

func (b *recordingBudget) Pause(_ context.Context, key string, _ time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pauses = append(b.pauses, key)
}

const ec2Throttled = `<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>Request limit exceeded.</Message></Error></Errors><RequestID>r</RequestID></Response>`

const ec2Regions = `<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>r</requestId><regionInfo/></DescribeRegionsResponse>`

// throttlingEC2 answers the first call with a throttle and the rest with an
// empty region list.
func throttlingEC2(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(ec2Throttled))
			return
		}
		_, _ = w.Write([]byte(ec2Regions))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func budgetedEC2(t *testing.T, ctx context.Context, url string) *ec2.Client {
	t.Helper()
	cfg, err := identityConfig(ctx, map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "AKIDEXAMPLE", "aws_secret_access_key": "secret",
		"aws_account_id": "123456789012",
	})
	require.NoError(t, err)
	return ec2.NewFromConfig(cfg, func(o *ec2.Options) {
		o.BaseEndpoint = awssdk.String(url)
		o.Retryer = retry.AddWithMaxBackoffDelay(retry.NewStandard(), time.Millisecond)
	})
}

// Every attempt of a call, the retry included, draws on the account's budget
// for that service and region, and a throttle answer is reported to it, so
// the account's other scope jobs back off too.
func TestRateBudget_EveryAttemptDrawsAndAThrottlePauses(t *testing.T) {
	srv, calls := throttlingEC2(t)
	budget := &recordingBudget{}
	ctx := collect.WithRateBudget(t.Context(), budget)

	_, err := budgetedEC2(t, ctx, srv.URL).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})

	require.NoError(t, err)
	require.EqualValues(t, 2, calls.Load(), "the throttled call was retried")
	key := "aws/123456789012/EC2/eu-west-1"
	assert.Equal(t, []string{key, key}, budget.waits, "the retry waited its turn as well")
	assert.Equal(t, []string{key}, budget.pauses)
}

// A budget with no room before the deadline fails the call as a throttle,
// which the sweep notes name: never a clean, empty listing.
func TestRateBudget_NoRoomFailsTheCallAsAThrottle(t *testing.T) {
	srv, calls := throttlingEC2(t)
	budget := &recordingBudget{deny: collect.ErrRateBudget}
	ctx := collect.WithRateBudget(t.Context(), budget)

	_, err := budgetedEC2(t, ctx, srv.URL).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})

	require.ErrorIs(t, err, collect.ErrRateBudget)
	assert.Zero(t, calls.Load(), "no call is sent without the budget's grant")
	assert.Contains(t, errorClass(err), "throttled")
}

// Outside a sync there is no budget, and calls go out as before.
func TestRateBudget_NoBudgetOnTheContextIsANoOp(t *testing.T) {
	srv, calls := throttlingEC2(t)
	_, err := budgetedEC2(t, t.Context(), srv.URL).DescribeRegions(t.Context(), &ec2.DescribeRegionsInput{})
	require.NoError(t, err)
	assert.EqualValues(t, 2, calls.Load())
}
