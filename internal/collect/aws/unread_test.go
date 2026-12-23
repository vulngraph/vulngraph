package aws

import (
	"context"
	"sync"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// cuttingEC2 ends the deadline inside a call and fails it with the context
// error, as an SDK call interrupted by the deadline does.
type cuttingEC2 struct {
	*fakeEC2
	cancel context.CancelFunc
}

func (c cuttingEC2) DescribeSecurityGroups(ctx context.Context, _ *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	c.cancel()
	return nil, ctx.Err()
}

func regionClient(region string, f ec2API) func(context.Context, map[string]string) (ec2API, string, error) {
	return func(context.Context, map[string]string) (ec2API, string, error) { return f, region, nil }
}

func fakeRegion() *fakeEC2 {
	return &fakeEC2{
		sgPages:       []*ec2.DescribeSecurityGroupsOutput{{SecurityGroups: []ec2types.SecurityGroup{{GroupId: awssdk.String("sg-1")}}}},
		instancePages: []*ec2.DescribeInstancesOutput{{}},
	}
}

// A region whose calls were interrupted by the deadline is named unread; one
// that finished before it is not, even when the deadline arrived right after.
func TestCollect_RegionCutMidwayIsNamedUnread(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Collector{newClient: regionClient("r1", cuttingEC2{fakeEC2: fakeRegion(), cancel: cancel})}

	res, err := c.Collect(ctx, map[string]string{"regions": "r1,r2"})

	require.NoError(t, err)
	require.True(t, res.Partial)
	require.ElementsMatch(t, []string{"r1", "r2"}, res.UnreadScopes)
}

// Global services are unread only when they did not run or were cut off. Ones
// that ran to the end of a live context, failures and all, are not.
func TestCollect_GlobalServicesAreUnreadOnlyWhenCut(t *testing.T) {
	noNetworkCfg(t)
	cfg := map[string]string{"role_arn": "arn:aws:iam::123456789012:role/graph", "regions": "r1"}
	sts := &fakeSTS{account: "123456789012"}

	t.Run("deadline before global services", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		c := withSTS(&Collector{newClient: regionClient("r1", cuttingEC2{fakeEC2: fakeRegion(), cancel: cancel})}, sts)
		res, err := c.Collect(ctx, cfg)
		require.NoError(t, err)
		require.Contains(t, res.UnreadScopes, globalServicesScope)
	})

	t.Run("live context", func(t *testing.T) {
		c := withSTS(&Collector{newClient: regionClient("r1", fakeRegion())}, sts)
		res, err := c.Collect(context.Background(), cfg)
		require.NoError(t, err)
		require.True(t, res.Partial, "the global services failed against the dead endpoint")
		require.Empty(t, res.UnreadScopes, "failing is not being cut off")
		require.Contains(t, res.ScopeDurations, globalServicesScope)
	})
}

// A sweep that always ends at the deadline must not read the same head of the
// region list every time: the next one starts with what was left unread.
func TestCollect_NextSweepStartsWithTheScopesTheLastOneLeftUnread(t *testing.T) {
	var mu sync.Mutex
	var order []string
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cut := cuttingEC2{fakeEC2: fakeRegion(), cancel: cancel}
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, cfg["region"])
		if len(order) == 2 {
			return cut, cfg["region"], nil
		}
		return fakeRegion(), cfg["region"], nil
	}}
	cfg := map[string]string{"regions": "r1,r2,r3", collect.ConnectorIDConfigKey: "conn-1"}

	_, err := c.Collect(ctx, cfg)
	require.NoError(t, err)
	require.Equal(t, []string{"r1", "r2"}, order, "the first sweep is cut off in r2")

	order = nil
	res, err := c.Collect(context.Background(), cfg)
	require.NoError(t, err)
	require.Equal(t, []string{"r2", "r3", "r1"}, order[:3], "r2 was cut and r3 never started, so they lead")
	require.Empty(t, res.UnreadScopes)

	order = nil
	_, err = c.Collect(context.Background(), cfg)
	require.NoError(t, err)
	require.Equal(t, []string{"r1", "r2", "r3"}, order[:3], "a complete sweep forgets the rotation")
}

func TestPlan_OrdersUnreadFirstAndGlobalServicesWhenUnread(t *testing.T) {
	var m unreadMemory
	cfg := map[string]string{collect.ConnectorIDConfigKey: "conn-1"}
	regions := []string{"a", "b", "c", "d"}

	_, got, globalFirst := m.plan(cfg, regions)
	require.Equal(t, regions, got)
	require.False(t, globalFirst)

	m.set("conn-1", []string{"c", globalServicesScope, "a"})
	id, got, globalFirst := m.plan(cfg, regions)
	require.Equal(t, "conn-1", id)
	require.Equal(t, []string{"a", "c", "b", "d"}, got, "unread regions first, each group in its own order")
	require.True(t, globalFirst)

	_, got, _ = m.plan(map[string]string{collect.ConnectorIDConfigKey: "conn-2"}, regions)
	require.Equal(t, regions, got, "one connector's leftovers never reorder another's sweep")
}
