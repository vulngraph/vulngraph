package aws

import (
	"context"
	"slices"
	"strings"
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
// The regions that never started are named first: that is the order the next
// sweep reads them in.
func TestCollect_RegionCutMidwayIsNamedUnread(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Collector{newClient: regionClient("r1", cuttingEC2{fakeEC2: fakeRegion(), cancel: cancel})}

	res, err := c.Collect(ctx, map[string]string{"region": "r1", "regions": "r1,r2"})

	require.NoError(t, err)
	require.True(t, res.Partial)
	require.Equal(t, []string{"r2", "r1"}, res.UnreadScopes)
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
		require.Equal(t, []string{globalServicesScope, "r1"}, res.UnreadScopes)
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

// sweepRecorder is a Collector whose regions record the order they start in
// and whose stalling regions end the sweep's deadline as soon as they run.
type sweepRecorder struct {
	mu      sync.Mutex
	order   []string
	cancel  context.CancelFunc
	stalled map[string]bool
}

func (s *sweepRecorder) collector() *Collector {
	return &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		region := cfg["region"]
		if region == "base" { // the opt-in status lookup, not a sweep of a region
			return fakeRegion(), region, nil
		}
		s.order = append(s.order, region)
		if s.stalled[region] {
			return cuttingEC2{fakeEC2: fakeRegion(), cancel: s.cancel}, region, nil
		}
		return fakeRegion(), region, nil
	}}
}

// sweep runs one Collect with a fresh deadline, handing it the previous
// sweep's unread scopes the way sync does.
func (s *sweepRecorder) sweep(t *testing.T, c *Collector, regions string, prevUnread []string) (order, unread []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.mu.Lock()
	s.order, s.cancel = nil, cancel
	s.mu.Unlock()
	cfg := map[string]string{"region": "base", "regions": regions}
	if len(prevUnread) > 0 {
		cfg[collect.UnreadScopesConfigKey] = strings.Join(prevUnread, ",")
	}
	res, err := c.Collect(ctx, cfg)
	require.NoError(t, err)
	return s.order, res.UnreadScopes
}

// A sweep that always ends at the deadline must not read the same head of the
// region list every time: the next one starts with what was left unread.
func TestCollect_NextSweepStartsWithTheScopesTheLastOneLeftUnread(t *testing.T) {
	s := &sweepRecorder{stalled: map[string]bool{"r2": true}}
	c := s.collector()

	order, unread := s.sweep(t, c, "r1,r2,r3", nil)
	require.Equal(t, []string{"r1", "r2"}, order, "the first sweep is cut off in r2")
	require.Equal(t, []string{"r3", "r2"}, unread, "r3 never started, r2 was cut midway")

	s.stalled = nil
	order, unread = s.sweep(t, c, "r1,r2,r3", unread)
	require.Equal(t, []string{"r3", "r2", "r1"}, order, "what the last sweep left unread leads, in its recorded order")
	require.Empty(t, unread)

	order, _ = s.sweep(t, c, "r1,r2,r3", unread)
	require.Equal(t, []string{"r1", "r2", "r3"}, order, "a complete sweep forgets the rotation")
}

// A region that stalls every time it runs is cut midway every sweep. Were it
// to lead the next sweep, it would spend that sweep's budget too and leave
// every region behind it unread for good; it goes after the regions that never
// started, so no other region is unread two sweeps in a row.
func TestCollect_StallingRegionDoesNotStarveTheOthers(t *testing.T) {
	regions := []string{"a", "stall", "b", "c"}
	s := &sweepRecorder{stalled: map[string]bool{"stall": true}}
	c := s.collector()

	var prev []string
	unreadIn := make([][]string, 6)
	for i := range unreadIn {
		_, prev = s.sweep(t, c, strings.Join(regions, ","), prev)
		unreadIn[i] = prev
		require.Contains(t, prev, "stall", "sweep %d: the stalling region is never read", i)
	}
	for i := 1; i < len(unreadIn); i++ {
		for _, r := range regions {
			if r == "stall" {
				continue
			}
			require.False(t, slices.Contains(unreadIn[i-1], r) && slices.Contains(unreadIn[i], r),
				"%s unread in sweeps %d and %d: %v then %v", r, i-1, i, unreadIn[i-1], unreadIn[i])
		}
	}
}

func TestSweepScopes(t *testing.T) {
	regions := []string{"a", "b", "c", "d"}
	tests := []struct {
		name       string
		prev       string
		withGlobal bool
		want       []string
	}{
		{"plain order, global services last", "", true, []string{"a", "b", "c", "d", globalServicesScope}},
		{"no global services without credentials", "", false, []string{"a", "b", "c", "d"}},
		{"unread first, in recorded order", "c,a", false, []string{"c", "a", "b", "d"}},
		{"unread global services lead too", "d," + globalServicesScope + ",b", true, []string{"d", globalServicesScope, "b", "a", "c"}},
		{"a recorded scope this sweep lacks is dropped", "gone,b", false, []string{"b", "a", "c", "d"}},
		{"global services recorded but not run this sweep", globalServicesScope + ",c", false, []string{"c", "a", "b", "d"}},
		{"duplicates and blanks ignored", " b ,,b,a", false, []string{"b", "a", "c", "d"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := map[string]string{collect.UnreadScopesConfigKey: tt.prev}
			require.Equal(t, tt.want, sweepScopes(cfg, regions, tt.withGlobal))
		})
	}
}

func TestSweepUnread_NeverStartedBeforeCut(t *testing.T) {
	tests := []struct {
		name string
		u    sweepUnread
		want []string
	}{
		{"nothing unread", sweepUnread{}, nil},
		{"only never started", sweepUnread{notStarted: []string{"b", "c"}}, []string{"b", "c"}},
		{"only cut", sweepUnread{cut: []string{"a"}}, []string{"a"}},
		{"never started lead", sweepUnread{cut: []string{"a"}, notStarted: []string{"b", globalServicesScope}}, []string{"b", globalServicesScope, "a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.u.scopes()
			if len(tt.want) == 0 {
				require.Empty(t, got)
				return
			}
			require.Equal(t, tt.want, got)
		})
	}
}
