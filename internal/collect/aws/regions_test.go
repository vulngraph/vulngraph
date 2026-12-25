package aws

import (
	"context"
	"errors"
	"sync"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"
)

// optInEC2 answers DescribeRegions with per-region opt-in statuses, and only
// when asked for every region: without AllRegions, AWS leaves the disabled
// ones out, so their status could not be read.
type optInEC2 struct {
	*fakeEC2
	status map[string]string
	err    error
}

func (o optInEC2) DescribeRegions(_ context.Context, in *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	if o.err != nil {
		return nil, o.err
	}
	out := &ec2.DescribeRegionsOutput{}
	for name, st := range o.status {
		if st == notOptedIn && !awssdk.ToBool(in.AllRegions) {
			continue
		}
		out.Regions = append(out.Regions, ec2types.Region{RegionName: awssdk.String(name), OptInStatus: awssdk.String(st)})
	}
	return out, nil
}

func TestWithoutDisabled(t *testing.T) {
	configured := []string{"eu-west-1", "me-south-1", "ap-east-1", "typo-1"}
	status := map[string]string{
		"eu-west-1":  "opt-in-not-required",
		"me-south-1": notOptedIn,
		"ap-east-1":  "opted-in",
	}
	tests := []struct {
		name string
		ec2  optInEC2
		want []string
	}{
		{"a not-opted-in region is dropped, an unreported one kept", optInEC2{fakeEC2: &fakeEC2{}, status: status}, []string{"eu-west-1", "ap-east-1", "typo-1"}},
		{"every region enabled", optInEC2{fakeEC2: &fakeEC2{}, status: map[string]string{"me-south-1": "opted-in"}}, configured},
		{"the lookup failing sweeps every configured region", optInEC2{fakeEC2: &fakeEC2{}, err: errors.New("UnauthorizedOperation")}, configured},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &Collector{newClient: regionClient("eu-west-1", tt.ec2)}
			require.Equal(t, tt.want, c.withoutDisabled(context.Background(), map[string]string{}, configured))
		})
	}

	t.Run("no client sweeps every configured region", func(t *testing.T) {
		c := &Collector{newClient: func(context.Context, map[string]string) (ec2API, string, error) {
			return nil, "", errors.New("no credentials")
		}}
		require.Equal(t, configured, c.withoutDisabled(context.Background(), map[string]string{}, configured))
	})
}

// A configured region the account has not opted in to is not swept, claims
// nothing complete, and is not named unread (no deadline left it unread).
func TestCollect_NotOptedInRegionIsNotSwept(t *testing.T) {
	var mu sync.Mutex
	var swept []string
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		mu.Lock()
		defer mu.Unlock()
		swept = append(swept, cfg["region"])
		return optInEC2{fakeEC2: fakeRegion(), status: map[string]string{"eu-west-1": "opt-in-not-required", "me-south-1": notOptedIn}}, cfg["region"], nil
	}}

	res, err := c.Collect(context.Background(), map[string]string{"region": "eu-west-1", "regions": "eu-west-1,me-south-1", "aws_account_id": testAccount})

	require.NoError(t, err)
	require.NotContains(t, swept, "me-south-1")
	require.Empty(t, res.UnreadScopes)
	require.NotContains(t, res.ScopeDurations, "me-south-1")
	var scopes []string
	for _, se := range res.CompletedEnumerations {
		scopes = append(scopes, se.Scope)
	}
	require.Contains(t, scopes, "eu-west-1/ec2:security-groups")
	for _, s := range scopes {
		require.NotContains(t, s, "me-south-1", "nothing in a region that was not read may be marked complete")
	}
}

// A sweep whose configured regions are all not opted in read no region: it is
// partial and says why, never an empty clean sweep.
func TestCollect_NoEnabledConfiguredRegionIsPartial(t *testing.T) {
	c := &Collector{newClient: regionClient("eu-west-1",
		optInEC2{fakeEC2: fakeRegion(), status: map[string]string{"me-south-1": notOptedIn, "ap-east-1": notOptedIn}})}

	res, err := c.Collect(t.Context(), map[string]string{"region": "eu-west-1", "regions": "me-south-1,ap-east-1"})

	require.NoError(t, err)
	require.True(t, res.Partial)
	require.Contains(t, res.PartialReasons, noEnabledRegionReason)
	require.Empty(t, res.CompletedEnumerations)
}

// A region named twice, in config or by DescribeRegions, is swept once, in its
// first position: twice would repeat its work, and name the scope twice in the
// sweep's reads.
func TestRegionsFor_EachRegionOnce(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		c := &Collector{newClient: regionClient("eu-west-1", &fakeEC2{})}
		got, _, err := c.regionsFor(t.Context(), map[string]string{"regions": "eu-west-1, us-east-1,eu-west-1 ,ap-south-1,us-east-1"})
		require.NoError(t, err)
		require.Equal(t, []string{"eu-west-1", "us-east-1", "ap-south-1"}, got)
	})
	t.Run("enumerated", func(t *testing.T) {
		out := &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{
			{RegionName: awssdk.String("eu-west-1")}, {RegionName: awssdk.String("us-east-1")}, {RegionName: awssdk.String("eu-west-1")},
		}}
		c := &Collector{newClient: regionClient("eu-west-1", &fakeEC2{regionsOut: out})}
		got, _, err := c.regionsFor(t.Context(), map[string]string{"region": "eu-west-1"})
		require.NoError(t, err)
		require.Equal(t, []string{"eu-west-1", "us-east-1"}, got)
	})
	t.Run("a sweep names each scope read once", func(t *testing.T) {
		c := &Collector{newClient: regionClient("eu-west-1", fakeRegion())}
		res, err := c.Collect(t.Context(), map[string]string{"region": "eu-west-1", "regions": "eu-west-1,eu-west-1"})
		require.NoError(t, err)
		require.Equal(t, []string{"eu-west-1"}, res.ReadScopes)
	})
}

// With no base region the opt-in lookup asks the partition's home region,
// never a configured region, which may be one the account has not enabled.
func TestWithoutDisabled_LooksUpFromTheHomeRegion(t *testing.T) {
	var lookedUpIn []string
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		lookedUpIn = append(lookedUpIn, cfg["region"])
		return optInEC2{fakeEC2: &fakeEC2{}, status: map[string]string{"me-south-1": notOptedIn}}, cfg["region"], nil
	}}

	got := c.withoutDisabled(t.Context(), map[string]string{}, []string{"me-south-1", "eu-west-1"})

	require.Equal(t, []string{"eu-west-1"}, got)
	require.Equal(t, []string{"us-east-1"}, lookedUpIn)

	lookedUpIn = nil
	c.withoutDisabled(t.Context(), map[string]string{}, []string{"us-gov-east-1", "us-gov-west-1"})
	require.Equal(t, []string{"us-gov-west-1"}, lookedUpIn, "a GovCloud connector asks its own partition, where us-east-1 cannot sign")

	lookedUpIn = nil
	c.withoutDisabled(t.Context(), map[string]string{}, []string{"cn-northwest-1"})
	require.Equal(t, []string{"cn-north-1"}, lookedUpIn)

	lookedUpIn = nil
	c.withoutDisabled(t.Context(), map[string]string{"region": "eu-central-1"}, []string{"me-south-1"})
	require.Equal(t, []string{"eu-central-1"}, lookedUpIn, "a configured base region is used as is")
}
