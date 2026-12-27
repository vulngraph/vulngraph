package aws

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestSSMInventoryRetryer_AdaptiveWithWidenedAttempts(t *testing.T) {
	var opts ssm.Options
	ssmInventoryRetryer(&opts)

	require.IsType(t, &retry.AdaptiveMode{}, opts.Retryer)
	require.Equal(t, 8, opts.Retryer.MaxAttempts())
}

// Backoff is jittered up to MaxBackoff, so a configured 30s shows as delays
// above the SDK's default 20s cap and none above 30s.
func TestSSMInventoryRetryer_MaxBackoffIs30s(t *testing.T) {
	var opts ssm.Options
	ssmInventoryRetryer(&opts)

	var longest time.Duration
	for range 300 {
		d, err := opts.Retryer.RetryDelay(100, errors.New("throttled"))
		require.NoError(t, err)
		longest = max(longest, d)
	}
	require.Greater(t, longest, retry.DefaultMaxBackoff)
	require.LessOrEqual(t, longest, 30*time.Second)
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

	got := client.(*ssm.Client).Options().Retryer
	require.IsType(t, &retry.AdaptiveMode{}, got, "a wrapper here means the ambient AWS_MAX_ATTEMPTS overrode the retryer")
	require.Equal(t, 8, got.MaxAttempts())
}

// blockingSSM blocks the describe and compliance calls until their context ends.
type blockingSSM struct {
	fakeSSM
	blockDescribe, blockCompliance bool
}

func (b *blockingSSM) DescribeInstanceInformation(ctx context.Context, in *ssm.DescribeInstanceInformationInput, o ...func(*ssm.Options)) (*ssm.DescribeInstanceInformationOutput, error) {
	if b.blockDescribe {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return b.fakeSSM.DescribeInstanceInformation(ctx, in, o...)
}

func (b *blockingSSM) ListResourceComplianceSummaries(ctx context.Context, in *ssm.ListResourceComplianceSummariesInput, o ...func(*ssm.Options)) (*ssm.ListResourceComplianceSummariesOutput, error) {
	if b.blockCompliance {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return b.fakeSSM.ListResourceComplianceSummaries(ctx, in, o...)
}

func TestStartRegionInventory_BlockedListingsAreCutOffAtBudget(t *testing.T) {
	prev := ssmListBudget
	ssmListBudget = 50 * time.Millisecond
	t.Cleanup(func() { ssmListBudget = prev })

	for name, fake := range map[string]*blockingSSM{
		"describe":   {blockDescribe: true},
		"compliance": {blockCompliance: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := &Collector{
				inventory: newInventoryCache(),
				newSSM:    func(context.Context, map[string]string) (ssmInventoryAPI, error) { return fake, nil },
			}
			r := c.startRegionInventory(context.Background(), nil, "acct", "eu-west-1", &inventoryBudget{remaining: time.Minute}, time.Now())

			select {
			case <-r.done:
			case <-time.After(10 * time.Second):
				t.Fatal("blocked SSM listing was not cut off at ssmListBudget")
			}

			inst := asset.Asset{ID: "i-1", Type: "ec2_instance", Metadata: map[string]string{}}
			r.apply(context.Background(), []asset.Asset{inst}, map[string]bool{}, time.Now())
			if name == "describe" {
				require.Error(t, r.err)
				require.Equal(t, asset.PackageInventoryNone, inst.Metadata[asset.MetaPackageInventory])
				require.Equal(t, gapUnavailable, inst.Metadata[asset.MetaPackageInventoryGap])
				return
			}
			require.NoError(t, r.err)
			require.NotEmpty(t, r.compliance.failed, "a cut-off compliance listing is recorded as failed, never as compliant")
		})
	}
}

// The inventory cache is per process: a sync process that had not read an
// instance stamped inventory_pending, the one that had read it
// no_inventory_data, and syncs landing on both flipped the verdict sweep to
// sweep. A pending instance keeps a stored no_inventory_data; nothing else is
// held, and an unread store leaves it pending.
func TestApply_PendingInstanceKeepsAStoredNoInventoryData(t *testing.T) {
	stamp := func(prior PriorInventoryGaps) map[string]string {
		t.Helper()
		done := make(chan struct{})
		close(done)
		r := &regionInventory{done: done, prior: prior, inv: map[string]vmInventory{
			"i-nodata": {gap: gapPending}, "i-pkgs": {gap: gapPending}, "i-new": {gap: gapPending}, "i-denied": {gap: gapAccessDenied},
		}}
		var instances []asset.Asset
		for _, id := range []string{"i-nodata", "i-pkgs", "i-new", "i-denied"} {
			instances = append(instances, asset.Asset{ID: id, Type: "ec2_instance", Metadata: map[string]string{}})
		}
		r.apply(context.Background(), instances, map[string]bool{}, time.Now())
		got := map[string]string{}
		for _, inst := range instances {
			require.Equal(t, asset.PackageInventoryNone, inst.Metadata[asset.MetaPackageInventory], "every verdict here is none")
			got[inst.ID] = inst.Metadata[asset.MetaPackageInventoryGap]
		}
		return got
	}
	var asked []string
	stored := func(_ context.Context, ids []string) (map[string]string, error) {
		asked = append(asked, ids...)
		return map[string]string{"i-nodata": gapNoInventoryData, "i-pkgs": "", "i-denied": gapNoInventoryData}, nil
	}
	require.Equal(t, map[string]string{
		"i-nodata": gapNoInventoryData, "i-pkgs": gapPending, "i-new": gapPending, "i-denied": gapAccessDenied,
	}, stamp(stored))
	require.ElementsMatch(t, []string{"i-nodata", "i-pkgs", "i-new"}, asked, "only pending instances are looked up")

	failing := func(context.Context, []string) (map[string]string, error) { return nil, errors.New("clickhouse down") }
	require.Equal(t, gapPending, stamp(failing)["i-nodata"], "an unread store leaves it pending")
	require.Equal(t, gapPending, stamp(nil)["i-nodata"], "no lookup wired: pending")
}
