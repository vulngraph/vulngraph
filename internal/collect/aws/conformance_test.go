package aws

import (
	"context"
	"net"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/invariants/conformance"
)

// The AWS collector under the conformance kit (internal/invariants/conformance):
// the whole collector, every service, against the kit's AWS protocol fixture,
// with each fault class on each scripted listing.

const conformanceAccount = "111111111111"

// conformanceTargets are the scripted listings and the claim each makes.
var conformanceTargets = []struct {
	op     string
	scope  string // the fault's region, "" for a global service
	target conformance.Target
}{
	{conformance.OpEC2Instances, "us-east-1", conformance.Target{Family: "ec2:instances", Scope: "us-east-1", Account: conformanceAccount, Types: []string{"ec2_instance"}, Permission: "ec2:DescribeInstances"}},
	{conformance.OpGuardDutyList, "us-east-1", conformance.Target{Family: collect.GuardDutyFindingsFamily, Scope: "us-east-1", Account: conformanceAccount, Permission: "guardduty:ListFindings"}},
	{conformance.OpRDSInstances, "us-east-1", conformance.Target{Family: "rds:databases", Scope: "us-east-1", Account: conformanceAccount, Types: []string{"rds_instance"}, Permission: "rds:DescribeDBInstances"}},
	{conformance.OpIAMRoles, "", conformance.Target{Family: "iam:roles", Scope: "global", Account: conformanceAccount, Types: []string{"iam_role"}, Permission: "iam:GetAccountAuthorizationDetails"}},
}

type awsConformance struct {
	fixture *conformance.AWS
	faulty  *conformance.Faulty
	cfg     map[string]string
	// unreachable is the region whose endpoints the collector's network
	// cannot reach ("" none).
	unreachable string
}

func newAWSConformance(t *testing.T, regions string) *awsConformance {
	t.Helper()
	fx := &conformance.AWS{Account: conformanceAccount, Instances: 7, DBs: 7, Roles: 7, Findings: 2}
	k := &awsConformance{fixture: fx, faulty: &conformance.Faulty{Next: fx, Proto: conformance.AWSProtocol{}, Hold: time.Minute}}
	srv := httptest.NewServer(k.faulty)
	t.Cleanup(srv.Close)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	// localhost, not 127.0.0.1: S3 Control prefixes the account to the host.
	t.Setenv("AWS_ENDPOINT_URL", strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	t.Setenv("AWS_S3_DISABLE_EXPRESS_SESSION_AUTH", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	t.Setenv("AWS_RESPONSE_CHECKSUM_VALIDATION", "when_required")
	k.cfg = map[string]string{"aws_access_key_id": "AKIAFIXTURE", "aws_secret_access_key": "fixture",
		"aws_account_id": conformanceAccount, "regions": regions, "region": strings.Split(regions, ",")[0]}
	return k
}

// collector is a production collector whose probes find k.unreachable's
// endpoints refusing connections.
func (k *awsConformance) collector() *Collector {
	c := New(nil)
	c.newClient = func(ctx context.Context, cfg map[string]string) (ec2API, string, error) {
		api, base, err := defaultClient(ctx, cfg)
		if err == nil && k.unreachable != "" && cfg["region"] == k.unreachable {
			api = refusingEC2{api}
		}
		return api, base, err
	}
	c.newOtherProbe = func(rcfg map[string]string) func(context.Context) error {
		if k.unreachable != "" && rcfg["region"] == k.unreachable {
			return func(context.Context) error { return refused() }
		}
		return lambdaProbe(rcfg)
	}
	return c
}

func refused() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
}

// refusingEC2 is an EC2 endpoint that refuses connections.
type refusingEC2 struct{ ec2API }

func (refusingEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return nil, refused()
}

func (k *awsConformance) collect(t *testing.T, budget time.Duration) collect.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	res, err := k.collector().Collect(ctx, k.cfg)
	require.NoError(t, err)
	return res
}

func TestConformance_AWSFaults(t *testing.T) {
	k := newAWSConformance(t, "us-east-1")
	clean := k.collect(t, time.Minute)
	require.False(t, clean.Partial, "the fixture reads clean: %q", clean.PartialReasons)
	conformance.Expect(t, "CK:aws claims", conformance.Claims(clean, true))
	for _, c := range conformanceTargets {
		require.NotEmpty(t, claimed(clean, c.target.ClaimKey()), "the clean sweep claims %s", c.target.ClaimKey())
		for _, class := range []conformance.Class{conformance.Forbidden, conformance.Throttle, conformance.ServerError, conformance.CutPage, conformance.Timeout} {
			fault := conformance.Fault{Class: class, Op: c.op, Scope: c.scope}
			if class == conformance.CutPage {
				fault.Page = 2
			}
			k.faulty.Set(fault)
			// The fixture answers a clean sweep in milliseconds. A held read
			// runs out this budget, and a failing IAM read retries for global
			// services' share of it.
			res := k.collect(t, 2*time.Second)
			require.Positivef(t, k.faulty.Hits(class), "the %s on %s was never served", class, c.op)
			conformance.Expect(t, "CK:aws "+string(class)+" "+c.target.Family, conformance.Faulted(clean, res, c.target, class))
			conformance.Expect(t, "CK:aws claims "+string(class)+" "+c.target.Family, conformance.Claims(res, true))
		}
	}
	k.faulty.Set()
}

func TestCollect_IAMGlobalShareTimeoutIsBudget(t *testing.T) {
	k := newAWSConformance(t, "us-east-1")
	k.faulty.Set(conformance.Fault{Class: conformance.Timeout, Op: conformance.OpIAMRoles})
	res := k.collect(t, 2*time.Second)
	require.Positive(t, k.faulty.Hits(conformance.Timeout))
	require.True(t, res.Partial)
	require.True(t, res.BudgetOnly, "%q", res.PartialReasons)
	require.Contains(t, res.UnreadScopes, globalServicesScope)
	require.Empty(t, claimed(res, "global/iam:roles"))
	require.Contains(t, strings.Join(res.PartialReasons, "; "), "iam not fully read (global): timed out")
}

// A region the collector's network cannot reach is read nowhere: nothing in
// it is claimed, and it is a budget, not a gap (collect.Result.BudgetOnly).
func TestConformance_AWSUnreachableRegion(t *testing.T) {
	k := newAWSConformance(t, "us-east-1,eu-west-1")
	clean := k.collect(t, time.Minute)
	require.False(t, clean.Partial, "%q", clean.PartialReasons)
	k.unreachable = "eu-west-1"
	res := k.collect(t, time.Minute)
	var v []conformance.Violation
	for _, c := range conformanceTargets {
		if c.scope == "" {
			continue
		}
		target := c.target
		target.Scope = k.unreachable
		v = append(v, conformance.Faulted(clean, res, target, conformance.Unreachable)...)
	}
	v = append(v, conformance.Faulted(clean, res, conformance.Target{Family: "ec2:security-groups", Scope: k.unreachable, Types: []string{"security_group"}}, conformance.Throttle)...)
	conformance.Expect(t, "CK:aws unreachable region", v)
}

// The ADR 117 unit contract: a failed unit leaves only its own scope
// unread, the run's note carries every unit's, and a retried unit counts
// once.
func TestConformance_AWSUnits(t *testing.T) {
	k := newAWSConformance(t, "us-east-1,eu-west-1")
	c := k.collector()
	ctx := context.Background()
	plan, err := c.PlanScopes(ctx, k.cfg)
	require.NoError(t, err)
	require.Len(t, plan, 3, "a unit per region and one for global services")
	read := func(u []string) collect.Part {
		p, err := c.CollectScopes(ctx, k.cfg, u)
		require.NoError(t, err)
		return spooled(t, p)
	}
	var parts []collect.Part
	for _, u := range plan {
		parts = append(parts, read(u))
	}
	whole, err := c.Join(ctx, k.cfg, parts, nil)
	require.NoError(t, err)
	require.False(t, whole.Partial, "%q", whole.PartialReasons)

	claimPrefix := func(scope string) string {
		if scope == globalServicesScope {
			return "global"
		}
		return scope
	}
	for i, u := range plan {
		rest := append(append([]collect.Part{}, parts[:i]...), parts[i+1:]...)
		joined, err := c.Join(ctx, k.cfg, rest, u)
		require.NoError(t, err)
		conformance.Expect(t, "CK:aws unit failed "+u[0], conformance.UnitFailed(whole, joined, conformance.Unit(u), claimPrefix, nil))
	}

	// Two units faulted for different reasons: the run's note names both.
	k.faulty.Set(conformance.Fault{Class: conformance.Forbidden, Op: conformance.OpEC2Instances, Scope: "us-east-1"},
		conformance.Fault{Class: conformance.ServerError, Op: conformance.OpRDSInstances, Scope: "eu-west-1"})
	faulted := []collect.Part{read(plan[0]), read(plan[1]), parts[2]}
	k.faulty.Set()
	joined, err := c.Join(ctx, k.cfg, faulted, nil)
	require.NoError(t, err)
	conformance.Expect(t, "CK:aws run note", conformance.RunNote(faulted, joined))

	// The first unit failed its first attempt and its retry read clean: the
	// run holds the retry's part alone, and counts it once.
	retried := append([]collect.Part{read(plan[0])}, parts[1:]...)
	joinedRetry, err := c.Join(ctx, k.cfg, retried, nil)
	require.NoError(t, err)
	conformance.Expect(t, "CK:aws retry", conformance.Retried(whole, joinedRetry))
}

func claimed(res collect.Result, scope string) []collect.ScopeEnumeration {
	var out []collect.ScopeEnumeration
	for _, se := range res.CompletedEnumerations {
		if se.Scope == scope {
			out = append(out, se)
		}
	}
	return out
}
