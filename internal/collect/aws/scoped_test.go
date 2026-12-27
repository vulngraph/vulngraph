package aws

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// splitEstate is three regions: r1 and r2 read in full, r3 refused one
// listing, so its sweep note names it and r3's security groups are not
// complete. A fresh one per sweep, as the fakes count their calls.
func splitEstate() *Collector {
	return withSTS(&Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		region := cfg["region"]
		f := &fakeEC2{
			sgPages: []*ec2.DescribeSecurityGroupsOutput{{SecurityGroups: []ec2types.SecurityGroup{{GroupId: awssdk.String("sg-" + region)}}}},
			instancePages: []*ec2.DescribeInstancesOutput{{Reservations: []ec2types.Reservation{{
				Instances: []ec2types.Instance{{InstanceId: awssdk.String("i-" + region)}},
			}}}},
			volumes: []ec2types.Volume{{VolumeId: awssdk.String("vol-" + region)}},
		}
		if region == "r3" {
			f.sgErr = errors.New("api error UnauthorizedOperation: denied")
		}
		return f, region, nil
	}}, &fakeSTS{account: "123456789012"})
}

var splitCfg = map[string]string{"region": "r1", "regions": "r1,r2,r3"}

// normalized drops what legitimately differs between two sweeps of the same
// estate (the clock, how long each scope took) and sorts what has no order.
func normalized(r collect.Result) collect.Result {
	for i := range r.Assets {
		r.Assets[i].DiscoveredAt, r.Assets[i].LastSeen = time.Time{}, time.Time{}
	}
	slices.SortFunc(r.Assets, func(a, b asset.Asset) int { return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Type, b.Type)) })
	slices.SortFunc(r.Edges, func(a, b asset.Edge) int {
		return cmp.Compare(a.SrcID+a.EdgeType+a.DstID, b.SrcID+b.EdgeType+b.DstID)
	})
	slices.SortFunc(r.CompletedEnumerations, func(a, b collect.ScopeEnumeration) int { return cmp.Compare(a.Scope, b.Scope) })
	for i := range r.Findings {
		r.Findings[i].FirstDetectedAt, r.Findings[i].DetectedAt = time.Time{}, time.Time{}
	}
	slices.Sort(r.PartialReasons)
	r.ScopeDurations = nil
	return r
}

// spooled is p as the run's job reads it back from Postgres.
func spooled(t *testing.T, p collect.Part) collect.Part {
	t.Helper()
	b, err := collect.EncodePart(p)
	require.NoError(t, err)
	out, err := collect.DecodePart(b)
	require.NoError(t, err)
	return out
}

// A sweep split into one job per scope, spooled and joined, is the sweep one
// job reads: the same inventory, claims, notes and verdict.
func TestSplitSweepEqualsTheSingleJobSweep(t *testing.T) {
	single, err := splitEstate().Collect(t.Context(), splitCfg)
	require.NoError(t, err)
	require.True(t, single.Partial, "the estate must exercise the partial path")

	c := splitEstate()
	units, err := c.PlanScopes(t.Context(), splitCfg)
	require.NoError(t, err)
	require.Equal(t, [][]string{{"r1"}, {"r2"}, {"r3"}}, units)
	var parts []collect.Part
	for _, u := range units {
		p, err := splitEstate().CollectScopes(t.Context(), splitCfg, u)
		require.NoError(t, err)
		parts = append(parts, spooled(t, p))
	}
	joined, err := c.Join(t.Context(), splitCfg, parts, nil)
	require.NoError(t, err)

	assert.Equal(t, normalized(single), normalized(joined))
}

// A scope whose job never reported is read nowhere: unread, the sweep
// partial and not a budget's doing, and nothing in it is complete, so
// nothing there can be retired for its absence. The scopes that did report
// keep their claims.
func TestJoinedSweepLeavesAnUnreportedScopeUnread(t *testing.T) {
	c := splitEstate()
	var parts []collect.Part
	for _, scope := range []string{"r1", "r2"} {
		p, err := splitEstate().CollectScopes(t.Context(), splitCfg, []string{scope})
		require.NoError(t, err)
		parts = append(parts, spooled(t, p))
	}
	res, err := c.Join(t.Context(), splitCfg, parts, []string{"r3"})
	require.NoError(t, err)

	assert.True(t, res.Partial)
	assert.Contains(t, res.UnreadScopes, "r3")
	assert.NotContains(t, res.ReadScopes, "r3")
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, "r3/"), "a claim in a scope no part read: %s", se.Scope)
	}
	assert.True(t, slices.ContainsFunc(res.CompletedEnumerations, func(se collect.ScopeEnumeration) bool {
		return se.Scope == "r1/ec2:volumes"
	}), "a scope that reported keeps its own claims")
	for _, a := range res.Assets {
		assert.NotEqual(t, "r3", a.Region, "an asset from a scope no part read")
	}
}

// Join refuses to assemble a sweep from nothing: with no part, nothing was
// read, which is a failure, never an empty, clean inventory.
func TestJoinWithNoPartIsAnError(t *testing.T) {
	_, err := splitEstate().Join(t.Context(), splitCfg, nil, []string{"r1"})
	require.Error(t, err)
}

// An account whose regions could not be listed is not split: the single-job
// sweep reads the base region and says why it read only that one.
func TestPlanScopes_UnlistedRegionsAreNotSplit(t *testing.T) {
	c := &Collector{newClient: regionClient("r1", &fakeEC2{regionsErr: errors.New("throttled")})}
	units, err := c.PlanScopes(t.Context(), map[string]string{"region": "r1"})
	require.NoError(t, err)
	assert.Empty(t, units)
}

// Parts from two different accounts never join: the role changed between
// the scope jobs, and one account's sweep must not carry another's.
func TestJoinRefusesPartsOfTwoAccounts(t *testing.T) {
	a, err := splitEstate().CollectScopes(t.Context(), splitCfg, []string{"r1"})
	require.NoError(t, err)
	b, err := splitEstate().CollectScopes(t.Context(), splitCfg, []string{"r2"})
	require.NoError(t, err)
	a.Carry = []byte(strings.Replace(string(a.Carry), `"account_id":"123456789012"`, `"account_id":"111111111111"`, 1))
	b.Carry = []byte(strings.Replace(string(b.Carry), `"account_id":"123456789012"`, `"account_id":"222222222222"`, 1))
	_, err = splitEstate().Join(t.Context(), splitCfg, []collect.Part{a, b}, nil)
	require.Error(t, err)
}
