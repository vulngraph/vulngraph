package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/stretchr/testify/require"
)

func TestSSMInventoryRetryer_WidensBeyondSDKDefault(t *testing.T) {
	var opts ssm.Options
	ssmInventoryRetryer(&opts)

	std, ok := opts.Retryer.(*retry.Standard)
	require.True(t, ok, "expected a *retry.Standard so MaxAttempts is inspectable")
	require.Equal(t, 8, std.MaxAttempts())

	delay, err := std.RetryDelay(100, errors.New("throttled"))
	require.NoError(t, err)
	require.LessOrEqual(t, delay, 30*time.Second)
}

// A throttle burst must not drain the client-side retry quota: the SDK default
// (500 tokens, 5 per throttle retry) runs dry after about 100 retries and every
// later call then fails without retrying.
func TestSSMInventoryRetryer_QuotaNotExhaustedByThrottleBurst(t *testing.T) {
	var opts ssm.Options
	ssmInventoryRetryer(&opts)

	for i := range 500 {
		_, err := opts.Retryer.GetRetryToken(context.Background(), errors.New("throttled"))
		require.NoError(t, err, "retry %d", i)
	}
}

// The real construction path matters: ssm.NewFromConfig wraps a Retryer in the
// ambient AWS_MAX_ATTEMPTS whenever RetryMaxAttempts is non-zero.
func TestSSMInventoryRetryer_SurvivesAmbientMaxAttempts(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	client, err := defaultSSM(context.Background(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "test", "aws_secret_access_key": "test",
	})
	require.NoError(t, err)

	std, ok := client.(*ssm.Client).Options().Retryer.(*retry.Standard)
	require.True(t, ok, "a wrapper here means the ambient AWS_MAX_ATTEMPTS overrode the retryer")
	require.Equal(t, 8, std.MaxAttempts())
}
