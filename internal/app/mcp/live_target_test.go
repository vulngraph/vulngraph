package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// recordingCaller is a serve-side LiveAWSCaller that records where each read
// was sent.
type recordingCaller struct {
	calls            int
	region, resource string
	err              error
	events           []map[string]any
}

func (r *recordingCaller) read(region, resource string) (map[string]any, error) {
	r.calls++
	r.region, r.resource = region, resource
	if r.err != nil {
		return nil, r.err
	}
	return map[string]any{"ok": true}, nil
}

func (r *recordingCaller) DescribeEC2Instance(_ context.Context, _, region, id string) (map[string]any, error) {
	return r.read(region, id)
}

func (r *recordingCaller) DescribeSecurityGroup(_ context.Context, _, region, id string) (map[string]any, error) {
	return r.read(region, id)
}

func (r *recordingCaller) DescribeLoadBalancer(_ context.Context, _, region, id string) (map[string]any, error) {
	return r.read(region, id)
}

func (r *recordingCaller) ListRolePolicies(_ context.Context, _, region, id string) (map[string]any, error) {
	return r.read(region, id)
}

func (r *recordingCaller) DescribeBucket(_ context.Context, _, region, id string) (map[string]any, error) {
	return r.read(region, id)
}

func (r *recordingCaller) LookupCloudTrailEvents(_ context.Context, _, region, id string, _, _ int) (map[string]any, error) {
	res, err := r.read(region, id)
	if err != nil {
		return nil, err
	}
	res["events"] = append([]map[string]any{}, r.events...)
	return res, nil
}

// liveGraphRows answers GetInventory from a fixed set.
type liveGraphRows struct {
	rows map[string]asset.Asset
	err  error
}

func (g liveGraphRows) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	if g.err != nil {
		return asset.Asset{}, g.err
	}
	a, ok := g.rows[id]
	if !ok {
		return asset.Asset{}, fmt.Errorf("GetInventory: %w", asset.ErrNotFound)
	}
	return a, nil
}

const (
	homeAccount  = "123456789012"
	otherAccount = "210987654321"
)

func targetConnectors() fakeLiveConnectors {
	return fakeLiveConnectors{
		"c1": {ID: "c1", Type: connector.TypeAWS, Enabled: true, Config: map[string]string{
			"region": "us-east-1", "role_arn": "arn:aws:iam::" + homeAccount + ":role/GraphReadOnly",
		}},
		"keys": {ID: "keys", Type: connector.TypeAWS, Enabled: true, Config: map[string]string{
			"region": "us-east-1", "aws_access_key_id": "AKIAEXAMPLE",
		}},
	}
}

func graphWith(rows ...asset.Asset) liveGraphRows {
	m := map[string]asset.Asset{}
	for _, a := range rows {
		m[a.ID] = a
	}
	return liveGraphRows{rows: m}
}

var euGroup = asset.Asset{ID: "sg-0abc", Type: "security_group", Provider: asset.ProviderAWS, Region: "eu-west-1", AccountID: homeAccount}

func targetOf(t *testing.T, res map[string]any) map[string]any {
	t.Helper()
	lt, ok := res["live_target"].(map[string]any)
	require.True(t, ok, "the answer says where it read: %v", res)
	return lt
}

func TestValidLiveRegion(t *testing.T) {
	for region, want := range map[string]bool{
		"eu-west-1": true, "us-east-1": true, "ap-southeast-2": true, "us-gov-west-1": true, "me-central-1": true,
		"": false, "eu-west": false, "EU-WEST-1": false, "eu-west-12": false, "eu-west-1 ": false,
		"eu-west-1\n": false, "eu-west-1/../x": false, "x.eu-west-1": false, "us-iso-east-1": false, "eu_west_1": false,
	} {
		require.Equal(t, want, validLiveRegion(region), "%q", region)
	}
}

func TestParseLiveARN(t *testing.T) {
	cases := map[string]struct {
		in   string
		ok   bool
		want liveARN
	}{
		"security group": {in: "arn:aws:ec2:eu-west-1:123456789012:security-group/sg-0abc", ok: true,
			want: liveARN{"aws", "ec2", "eu-west-1", "123456789012", "security-group/sg-0abc"}},
		"iam role, no region": {in: "arn:aws:iam::123456789012:role/path/deploy", ok: true,
			want: liveARN{"aws", "iam", "", "123456789012", "role/path/deploy"}},
		"s3, no region or account": {in: "arn:aws:s3:::my-bucket", ok: true,
			want: liveARN{"aws", "s3", "", "", "my-bucket"}},
		"load balancer keeps its colons": {in: "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188", ok: true,
			want: liveARN{"aws", "elasticloadbalancing", "eu-west-1", "123456789012", "loadbalancer/app/web/50dc6c495c0c9188"}},
		"gov partition": {in: "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-1", ok: true,
			want: liveARN{"aws-us-gov", "ec2", "us-gov-west-1", "123456789012", "instance/i-1"}},
		"bare id":       {in: "sg-0abc"},
		"too few parts": {in: "arn:aws:ec2:eu-west-1"},
		"no resource":   {in: "arn:aws:ec2:eu-west-1:123456789012:"},
		"no service":    {in: "arn:aws::eu-west-1:123456789012:x"},
	}
	for name, tc := range cases {
		got, ok := parseLiveARN(tc.in)
		require.Equal(t, tc.ok, ok, name)
		require.Equal(t, tc.want, got, name)
	}
}

// The production bug: a multi-region connector's group in eu-west-1 was read
// in the connector's home region and came back not found. The graph places it.
func TestLiveTargeting_RegionComesFromTheGraph(t *testing.T) {
	inner := &recordingCaller{}
	l := NewLiveAWSTargeting(inner, graphWith(euGroup), targetConnectors())
	res, err := l.DescribeSecurityGroup(context.Background(), "c1", "", "sg-0abc")
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", inner.region)
	require.Equal(t, "sg-0abc", inner.resource)
	lt := targetOf(t, res)
	require.Equal(t, regionFromGraph, lt["region_source"])
	require.Equal(t, "match", lt["account_check"])
	require.NotContains(t, lt, "region_fallback")
}

func TestLiveTargeting_RegionOrder(t *testing.T) {
	cases := map[string]struct {
		region, resource       string
		wantRegion, wantSource string
		wantResource           string
	}{
		"the request wins over the graph": {region: "eu-central-1", resource: "sg-0abc",
			wantRegion: "eu-central-1", wantSource: regionFromRequest, wantResource: "sg-0abc"},
		"the ARN wins over the graph": {resource: "arn:aws:ec2:ap-south-1:" + homeAccount + ":security-group/sg-0abc",
			wantRegion: "ap-south-1", wantSource: regionFromARN, wantResource: "sg-0abc"},
		"the request may repeat the ARN's region": {region: "ap-south-1", resource: "arn:aws:ec2:ap-south-1:" + homeAccount + ":security-group/sg-0abc",
			wantRegion: "ap-south-1", wantSource: regionFromARN, wantResource: "sg-0abc"},
		"the graph": {resource: "sg-0abc",
			wantRegion: "eu-west-1", wantSource: regionFromGraph, wantResource: "sg-0abc"},
		"the connector, as a fallback": {resource: "sg-unknown",
			wantRegion: "us-east-1", wantSource: regionFromConnector, wantResource: "sg-unknown"},
	}
	for name, tc := range cases {
		inner := &recordingCaller{}
		res, err := NewLiveAWSTargeting(inner, graphWith(euGroup), targetConnectors()).
			DescribeSecurityGroup(context.Background(), "c1", tc.region, tc.resource)
		require.NoError(t, err, name)
		require.Equal(t, tc.wantRegion, inner.region, name)
		require.Equal(t, tc.wantResource, inner.resource, name)
		require.Equal(t, tc.wantSource, targetOf(t, res)["region_source"], name)
	}
}

// A fallback region must say it is one: the answer from the connector's home
// region is not an answer about the resource's region.
func TestLiveTargeting_FallbackSaysSo(t *testing.T) {
	for name, assets := range map[string]LiveAssetLocator{
		"not in the graph":           graphWith(),
		"graph read failed":          liveGraphRows{err: errors.New("clickhouse: timeout")},
		"no graph wired":             nil,
		"graph row without a region": graphWith(asset.Asset{ID: "sg-unknown", Provider: asset.ProviderAWS, Region: "global"}),
	} {
		inner := &recordingCaller{}
		res, err := NewLiveAWSTargeting(inner, assets, targetConnectors()).
			DescribeSecurityGroup(context.Background(), "c1", "", "sg-unknown")
		require.NoError(t, err, name)
		require.Equal(t, "us-east-1", inner.region, name)
		lt := targetOf(t, res)
		require.Equal(t, true, lt["region_fallback"], name)
		require.Contains(t, lt["note"], "fallback", name)
		require.Contains(t, lt["note"], "us-east-1", name)
	}

	// The CloudTrail lookup carries the same block beside its events.
	inner := &recordingCaller{}
	res, err := NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).
		LookupCloudTrailEvents(context.Background(), "c1", "", "deploy", 24, 50)
	require.NoError(t, err)
	require.Contains(t, res, "events")
	require.Equal(t, true, targetOf(t, res)["region_fallback"])
}

// An ARN gives the read its id: the id for EC2, the name for IAM and S3, the
// whole ARN for a load balancer.
func TestLiveTargeting_TakesTheIDFromAnARN(t *testing.T) {
	lb := "arn:aws:elasticloadbalancing:eu-west-1:" + homeAccount + ":loadbalancer/app/web/50dc6c495c0c9188"
	l := func(inner *recordingCaller) *LiveAWSTargeting {
		return NewLiveAWSTargeting(inner, graphWith(), targetConnectors())
	}
	ctx := context.Background()
	for name, tc := range map[string]struct {
		call         func(*LiveAWSTargeting) (map[string]any, error)
		wantResource string
		wantRegion   string
	}{
		"instance": {func(t *LiveAWSTargeting) (map[string]any, error) {
			return t.DescribeEC2Instance(ctx, "c1", "", "arn:aws:ec2:eu-west-1:"+homeAccount+":instance/i-0abc")
		}, "i-0abc", "eu-west-1"},
		"load balancer": {func(t *LiveAWSTargeting) (map[string]any, error) {
			return t.DescribeLoadBalancer(ctx, "c1", "", lb)
		}, lb, "eu-west-1"},
		"role": {func(t *LiveAWSTargeting) (map[string]any, error) {
			return t.ListRolePolicies(ctx, "c1", "", "arn:aws:iam::"+homeAccount+":role/service-role/deploy")
		}, "deploy", ""},
		"bucket": {func(t *LiveAWSTargeting) (map[string]any, error) {
			return t.DescribeBucket(ctx, "c1", "", "arn:aws:s3:::my-bucket")
		}, "my-bucket", ""},
	} {
		inner := &recordingCaller{}
		res, err := tc.call(l(inner))
		require.NoError(t, err, name)
		require.Equal(t, tc.wantResource, inner.resource, name)
		require.Equal(t, tc.wantRegion, inner.region, name)
		require.NotContains(t, targetOf(t, res), "region_fallback", "%s: a global resource has no region to fall back from", name)
	}
}

func TestLiveTargeting_RefusesBadInput(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(*LiveAWSTargeting) error{
		"bad region": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeSecurityGroup(ctx, "c1", "eu-west-1;rm", "sg-0abc")
			return err
		},
		"ARN of another service": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeSecurityGroup(ctx, "c1", "", "arn:aws:ec2:eu-west-1:"+homeAccount+":instance/i-1")
			return err
		},
		"malformed ARN": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeSecurityGroup(ctx, "c1", "", "arn:aws:ec2")
			return err
		},
		"ARN region is not a region": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeSecurityGroup(ctx, "c1", "", "arn:aws:ec2:EU:"+homeAccount+":security-group/sg-1")
			return err
		},
		"request and ARN regions differ": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeSecurityGroup(ctx, "c1", "us-east-1", "arn:aws:ec2:eu-west-1:"+homeAccount+":security-group/sg-1")
			return err
		},
		"control character": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeEC2Instance(ctx, "c1", "", "i-1\n")
			return err
		},
	} {
		inner := &recordingCaller{}
		err := call(NewLiveAWSTargeting(inner, graphWith(euGroup), targetConnectors()))
		var te *liveTargetError
		require.ErrorAs(t, err, &te, name)
		require.Equal(t, LiveErrInvalidArgument, te.Class, name)
		require.Zero(t, inner.calls, "%s: refused before the worker is asked", name)
	}
}

// A resource in another account is refused, not read in the connector's.
func TestLiveTargeting_RefusesAnotherAccount(t *testing.T) {
	ctx := context.Background()
	foreign := asset.Asset{ID: "sg-0abc", Provider: asset.ProviderAWS, Region: "eu-west-1", AccountID: otherAccount}
	for name, call := range map[string]func(*LiveAWSTargeting) error{
		"from the graph": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeSecurityGroup(ctx, "c1", "", "sg-0abc")
			return err
		},
		"from the ARN": func(l *LiveAWSTargeting) error {
			_, err := l.ListRolePolicies(ctx, "c1", "", "arn:aws:iam::"+otherAccount+":role/deploy")
			return err
		},
	} {
		inner := &recordingCaller{}
		err := call(NewLiveAWSTargeting(inner, graphWith(foreign), targetConnectors()))
		var te *liveTargetError
		require.ErrorAs(t, err, &te, name)
		require.Equal(t, LiveErrAccountMismatch, te.Class, name)
		require.Contains(t, te.LiveSafeText(), otherAccount, name)
		require.Contains(t, te.LiveSafeText(), homeAccount, name)
		require.Contains(t, te.LiveSafeText(), "connector c1", name)
		require.Zero(t, inner.calls, name)
	}

	// A connector whose account is not recorded cannot be compared: the read
	// runs, and the answer says the check is unknown rather than a match.
	inner := &recordingCaller{}
	res, err := NewLiveAWSTargeting(inner, graphWith(foreign), targetConnectors()).
		DescribeSecurityGroup(ctx, "keys", "", "sg-0abc")
	require.NoError(t, err)
	require.Equal(t, "connector_account_unknown", targetOf(t, res)["account_check"])
}

// Not found names what was searched: the kind, the id, the region and the
// connector, and whether the region was a fallback.
func TestLiveTargeting_NotFoundNamesTheSearch(t *testing.T) {
	ctx := context.Background()
	notFound := &LiveAWSError{Op: "live_aws.describe_security_group", Class: LiveErrNotFound}

	inner := &recordingCaller{err: fmt.Errorf("DescribeSecurityGroup: %w", notFound)}
	_, err := NewLiveAWSTargeting(inner, graphWith(euGroup), targetConnectors()).DescribeSecurityGroup(ctx, "c1", "", "sg-0abc")
	var te *liveTargetError
	require.ErrorAs(t, err, &te)
	require.Equal(t, LiveErrNotFound, te.Class)
	require.Contains(t, te.LiveSafeText(), "security group sg-0abc not found in eu-west-1 (account "+homeAccount+") via connector c1")
	require.NotContains(t, te.LiveSafeText(), "connector or")
	require.NotContains(t, te.LiveSafeText(), "fallback")

	inner = &recordingCaller{err: notFound}
	_, err = NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).DescribeEC2Instance(ctx, "c1", "", "i-0abc")
	require.ErrorAs(t, err, &te)
	require.Contains(t, te.LiveSafeText(), "instance i-0abc not found in us-east-1")
	require.Contains(t, te.LiveSafeText(), "fallback", "a not-found in a fallback region says so")

	inner = &recordingCaller{err: notFound}
	_, err = NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).ListRolePolicies(ctx, "c1", "", "deploy")
	require.ErrorAs(t, err, &te)
	require.Contains(t, te.LiveSafeText(), "IAM role deploy not found (account "+homeAccount+") via connector c1")
}

func TestLiveTargeting_ConnectorNotFound(t *testing.T) {
	ctx := context.Background()
	inner := &recordingCaller{}
	_, err := NewLiveAWSTargeting(inner, graphWith(euGroup), targetConnectors()).DescribeSecurityGroup(ctx, "nope", "", "sg-0abc")
	var te *liveTargetError
	require.ErrorAs(t, err, &te)
	require.Equal(t, LiveErrConnectorNotFound, te.Class)
	require.Contains(t, te.LiveSafeText(), "connector nope not found")
	require.NotContains(t, te.LiveSafeText(), "resource")
	require.Zero(t, inner.calls)

	// Deleted between serve's lookup and the worker's: the worker's class.
	inner = &recordingCaller{err: &LiveAWSError{Op: "live_aws.describe_security_group", Class: LiveErrConnectorNotFound}}
	_, err = NewLiveAWSTargeting(inner, graphWith(euGroup), targetConnectors()).DescribeSecurityGroup(ctx, "c1", "", "sg-0abc")
	require.ErrorAs(t, err, &te)
	require.Contains(t, te.LiveSafeText(), "connector c1 not found")
}

// End to end through the real worker route: the region serve resolved is the
// region the worker reads in.
func TestLiveTargeting_RegionReachesTheWorker(t *testing.T) {
	live := &recordingLive{result: map[string]any{"group_id": "sg-0abc"}}
	conns := targetConnectors()
	l := NewLiveAWSTargeting(fakeWorker(t, live), graphWith(euGroup), conns)
	_, err := l.DescribeSecurityGroup(context.Background(), "c1", "", "sg-0abc")
	require.NoError(t, err)
	require.Equal(t, []string{"DescribeSecurityGroup"}, live.calls)
	require.Equal(t, "eu-west-1", live.region)

	live.err = fmt.Errorf("x: %w", errLiveResourceNotFound)
	_, err = l.DescribeSecurityGroup(context.Background(), "c1", "", "sg-0abc")
	var te *liveTargetError
	require.ErrorAs(t, err, &te)
	require.Contains(t, te.LiveSafeText(), "not found in eu-west-1 (account "+homeAccount+") via connector c1")
}

// The worker refuses a region that is not an AWS region name before any read.
func TestLiveRPC_RefusesABadRegion(t *testing.T) {
	for _, region := range []string{"eu-west-1x", "EU-WEST-1", "eu-west-1.evil.example", "../eu-west-1", "eu west 1"} {
		live := &recordingLive{}
		rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
			liveRPCRequest{Action: "describe_security_group", ConnectorID: "c1", Resource: "sg-1", Region: region})
		require.Equal(t, http.StatusBadRequest, rec.Code, region)
		require.Equal(t, string(LiveErrInvalidArgument), liveClassOfResponse(t, rec), region)
		require.Empty(t, live.calls, region)
	}
	live := &recordingLive{result: map[string]any{}}
	rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
		liveRPCRequest{Action: "describe_security_group", ConnectorID: "c1", Resource: "sg-1", Region: "eu-west-1"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "eu-west-1", live.region)
}

// The worker reads in the requested region, and in the connector's home
// region when none is given; a bad region never reaches the SDK.
func TestAWSConfig_RegionOverride(t *testing.T) {
	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("us-east-1")})
	cfg, err := caller.awsConfig(context.Background(), "c1", "eu-west-1")
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", cfg.Region)

	cfg, err = caller.awsConfig(context.Background(), "c1", "")
	require.NoError(t, err)
	require.Equal(t, "us-east-1", cfg.Region)

	_, err = caller.awsConfig(context.Background(), "c1", "eu-west-1.evil.example")
	require.ErrorIs(t, err, errLiveInvalidArgument)
}

func TestLiveConnectorAccount(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg  map[string]string
		want string
	}{
		"role":           {map[string]string{"role_arn": "arn:aws:iam::" + homeAccount + ":role/GraphReadOnly"}, homeAccount},
		"read-only role": {map[string]string{"role_arn": "arn:aws:iam::" + otherAccount + ":role/x", "readonly_role_arn": "arn:aws:iam::" + homeAccount + ":role/ro"}, homeAccount},
		"org child": {map[string]string{"org_connector_id": "org", "role_arn": "arn:aws:iam::" + homeAccount + ":role/GraphReadOnly",
			"hub_role_arn": "arn:aws:iam::" + otherAccount + ":role/GraphHub", "aws_account_id": homeAccount}, homeAccount},
		"recorded account": {map[string]string{"aws_access_key_id": "AKIA", "account_id": homeAccount}, homeAccount},
		"static keys":      {map[string]string{"aws_access_key_id": "AKIA"}, ""},
		"garbage account":  {map[string]string{"account_id": "12345"}, ""},
	} {
		require.Equal(t, tc.want, liveConnectorAccount(tc.cfg), name)
	}
}

// S3 and IAM are global, but their account still counts: a bucket or role
// the graph places in another account is refused, not read.
func TestLiveTargeting_AccountCheckOnGlobalResources(t *testing.T) {
	ctx := context.Background()
	roleARN := "arn:aws:iam::" + otherAccount + ":role/deploy"
	graph := graphWith(
		asset.Asset{ID: "their-bucket", Type: "s3_bucket", Provider: asset.ProviderAWS, Region: "eu-west-1", AccountID: otherAccount},
		asset.Asset{ID: "our-bucket", Type: "s3_bucket", Provider: asset.ProviderAWS, Region: "eu-west-1", AccountID: homeAccount},
	)
	for name, call := range map[string]func(*LiveAWSTargeting) error{
		"bucket from the graph": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeBucket(ctx, "c1", "", "their-bucket")
			return err
		},
		"bucket ARN, account from the graph": func(l *LiveAWSTargeting) error {
			_, err := l.DescribeBucket(ctx, "c1", "", "arn:aws:s3:::their-bucket")
			return err
		},
		"role ARN": func(l *LiveAWSTargeting) error {
			_, err := l.ListRolePolicies(ctx, "c1", "", roleARN)
			return err
		},
	} {
		inner := &recordingCaller{}
		err := call(NewLiveAWSTargeting(inner, graph, targetConnectors()))
		var te *liveTargetError
		require.ErrorAs(t, err, &te, name)
		require.Equal(t, LiveErrAccountMismatch, te.Class, name)
		require.Zero(t, inner.calls, name)
	}

	inner := &recordingCaller{}
	res, err := NewLiveAWSTargeting(inner, graph, targetConnectors()).DescribeBucket(ctx, "c1", "", "our-bucket")
	require.NoError(t, err)
	lt := targetOf(t, res)
	require.Equal(t, "match", lt["account_check"])
	require.Equal(t, regionNotRegional, lt["region_source"], "a bucket's region is S3's to report, not the graph's")
	require.Empty(t, inner.region)
}

// CloudTrail searches the connector's own account whatever account a
// principal ARN names, so it is never refused for that, and says so.
func TestLiveTargeting_CloudTrailSearchesTheConnectorAccount(t *testing.T) {
	inner := &recordingCaller{events: []map[string]any{{"event_name": "AssumeRole"}}}
	res, err := NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).
		LookupCloudTrailEvents(context.Background(), "c1", "eu-west-1", "arn:aws:iam::"+otherAccount+":role/deploy", 24, 50)
	require.NoError(t, err)
	require.Equal(t, 1, inner.calls)
	lt := targetOf(t, res)
	require.Equal(t, "connector_account_searched", lt["account_check"])
	require.Contains(t, lt["account_note"], homeAccount)
	require.Contains(t, lt["account_note"], "connector c1")
	require.NotContains(t, lt, "empty_result_conclusive")
}

// No events from a fallback region prove nothing, and the answer says so.
func TestLiveTargeting_EmptyFallbackCloudTrailProvesNothing(t *testing.T) {
	inner := &recordingCaller{}
	res, err := NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).
		LookupCloudTrailEvents(context.Background(), "c1", "", "deploy", 24, 50)
	require.NoError(t, err)
	lt := targetOf(t, res)
	require.Equal(t, false, lt["empty_result_conclusive"])
	require.Contains(t, lt["note"], "proves nothing")

	// Events found, or an empty answer from the resource's own region, carry no such note.
	for name, tc := range map[string]struct {
		region string
		events []map[string]any
	}{
		"events in the fallback": {events: []map[string]any{{"event_name": "x"}}},
		"empty in its region":    {region: "eu-west-1"},
	} {
		inner := &recordingCaller{events: tc.events}
		res, err := NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).
			LookupCloudTrailEvents(context.Background(), "c1", tc.region, "deploy", 24, 50)
		require.NoError(t, err, name)
		require.NotContains(t, targetOf(t, res), "empty_result_conclusive", name)
	}
}

func TestLiveTargeting_ClassicLoadBalancerIsNotRead(t *testing.T) {
	ctx := context.Background()
	inner := &recordingCaller{}
	_, err := NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).
		DescribeLoadBalancer(ctx, "c1", "", "arn:aws:elasticloadbalancing:eu-west-1:"+homeAccount+":loadbalancer/legacy-web")
	var te *liveTargetError
	require.ErrorAs(t, err, &te)
	require.Equal(t, LiveErrInvalidArgument, te.Class)
	require.Contains(t, te.LiveSafeText(), "Classic Load Balancer")
	require.Contains(t, te.LiveSafeText(), "only ELBv2")
	require.Zero(t, inner.calls)

	// By name the kind is unknown before the read; a not-found says only ELBv2 is read.
	inner = &recordingCaller{err: &LiveAWSError{Op: "live_aws.describe_load_balancer", Class: LiveErrNotFound}}
	_, err = NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).DescribeLoadBalancer(ctx, "c1", "eu-west-1", "legacy-web")
	require.ErrorAs(t, err, &te)
	require.Contains(t, te.LiveSafeText(), "only ELBv2 load balancers are read")
}

// A credential failure in a region other than the connector's home says the
// region may not be enabled; in the home region it keeps the plain class text.
func TestLiveTargeting_CredentialFailureOutsideTheHomeRegion(t *testing.T) {
	ctx := context.Background()
	credErr := &LiveAWSError{Op: "live_aws.describe_security_group", Class: LiveErrCredential}

	inner := &recordingCaller{err: credErr}
	_, err := NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).DescribeSecurityGroup(ctx, "c1", "ap-east-1", "sg-0abc")
	var te *liveTargetError
	require.ErrorAs(t, err, &te)
	require.Equal(t, LiveErrCredential, te.Class)
	require.Contains(t, te.LiveSafeText(), "region may not be enabled for this account")

	inner = &recordingCaller{err: credErr}
	_, err = NewLiveAWSTargeting(inner, graphWith(), targetConnectors()).DescribeSecurityGroup(ctx, "c1", "us-east-1", "sg-0abc")
	require.False(t, errors.As(err, &te))
	require.ErrorIs(t, err, credErr)
}
