package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	smtypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// standardSweep is a sweep's context whose clients dial the endpoints the SDK
// resolves, as withSweepNotes finds for a connector with no custom endpoint.
func standardSweep(ctx context.Context) (context.Context, *partialNotes) {
	ctx, n := withPartialNotes(ctx)
	n.standardEndpoints = true
	return ctx, n
}

func TestUnsupportedOperation(t *testing.T) {
	require.True(t, unsupportedOperation(apiResponseErr(400, "UnknownOperationException", "")))
	require.True(t, unsupportedOperation(apiResponseErr(400, "InvalidAction", "The action or operation requested is invalid.")))
	for name, err := range map[string]error{
		"denied":       apiResponseErr(403, "AccessDeniedException", ""),
		"access":       apiResponseErr(400, "AccessDenied", ""),
		"throttled":    apiResponseErr(400, "ThrottlingException", ""),
		"server fault": apiResponseErr(500, "UnknownOperationException", ""),
		"no response":  apiErr{code: "UnknownOperationException"},
		"dns":          sdkDNSErr("sagemaker.ap-south-2.amazonaws.com", true),
	} {
		require.False(t, unsupportedOperation(err), name)
	}
}

// A listing the region does not offer is N/A, and the collector reads the
// others: SageMaker runs models in a region that has no notebook instances.
func TestReadSageMaker_ListingNotOfferedIsNA(t *testing.T) {
	f := &fakeSageMaker{
		listModelsErr: apiResponseErr(400, "UnknownOperationException", ""),
		notebookPages: [][]smtypes.NotebookInstanceSummary{{{NotebookInstanceName: awssdk.String("nb"), NotebookInstanceArn: awssdk.String("arn:nb")}}},
	}
	ctx, notes := standardSweep(t.Context())
	got, err := readSageMaker(ctx, f, "ap-south-2", "111", time.Now())
	require.NoError(t, err, "one listing not offered does not fail the others")
	require.Len(t, typed(got, "sagemaker_notebook"), 1)
	var res collect.Result
	notes.apply(&res)
	require.False(t, res.Partial)
	require.Equal(t, []collect.NotOffered{{Scope: "ap-south-2", What: "sagemaker models"}}, res.NotOffered)
}

// Behind a custom endpoint (an emulator, a proxy) or outside a sweep, the
// same answer is a failed read: only AWS's own endpoint says what AWS offers.
func TestReadSageMaker_NotOfferedNeedsTheStandardEndpoint(t *testing.T) {
	f := &fakeSageMaker{listModelsErr: apiResponseErr(400, "UnknownOperationException", "")}
	custom, _ := withPartialNotes(t.Context())
	_, err := readSageMaker(custom, f, "ap-south-2", "111", time.Now())
	require.Error(t, err)
	_, err = readSageMaker(t.Context(), f, "ap-south-2", "111", time.Now())
	require.Error(t, err)
}

// RDS answers DescribeDBProxies with InvalidAction where RDS Proxy is not
// offered: N/A, so the region is not partial for it. A denied listing is
// still a named gap.
func TestCollectRDSPosture_ProxiesNotOfferedIsNA(t *testing.T) {
	f := newFakeRDSPosture()
	f.clusterPages = [][]rdstypes.DBCluster{{{DBClusterArn: awssdk.String("arn:c"), Engine: awssdk.String("aurora-postgresql")}}}
	f.proxyErr = apiResponseErr(400, "InvalidAction", "The action or operation requested is invalid. Verify that the action is typed correctly.")
	ctx, notes := standardSweep(t.Context())
	got, partial, err := collectRDSPosture(ctx, f, "ap-southeast-7", "111", time.Now(), nil)
	require.NoError(t, err)
	require.False(t, partial, "a listing the region does not offer is no gap")
	require.Len(t, typed(got, "rds_cluster"), 1)
	var res collect.Result
	notes.apply(&res)
	require.Equal(t, []collect.NotOffered{{Scope: "ap-southeast-7", What: "rds proxies"}}, res.NotOffered)

	f.proxyErr = apiResponseErr(403, "AccessDenied", "")
	_, partial, err = collectRDSPosture(ctx, f, "ap-southeast-7", "111", time.Now(), nil)
	require.NoError(t, err)
	require.True(t, partial, "a denied listing stays a gap")
}

// A region-limited service whose endpoint answers that it does not implement
// the listing is withdrawn like one whose endpoint does not resolve; the same
// answer from a service AWS runs everywhere, and an AccessDenied from a
// region-limited one, stay skipped reads the connector names.
func TestUnsupportedOperationIsWithdrawn(t *testing.T) {
	saved := regionalServices
	t.Cleanup(func() { regionalServices = saved })
	host := func(string) string { return "x.ap-south-2.amazonaws.com" }
	failing := func(err error) regionalFn {
		return whole(func(context.Context, map[string]string, string, string, time.Time) ([]asset.Asset, error) {
			return nil, err
		})
	}
	unknownOp := apiResponseErr(400, "UnknownOperationException", "")
	regionalServices = []regionalService{
		{name: "limited", host: host, regionLimited: true, family: "x:things", types: []string{"x_thing"}, fn: failing(unknownOp)},
		{name: "everywhere", host: host, family: "x:everywhere", types: []string{"x_thing"}, fn: failing(unknownOp)},
		{name: "denied", host: host, regionLimited: true, family: "x:denied", types: []string{"x_thing"}, fn: failing(apiResponseErr(400, "AccessDeniedException", ""))},
	}
	var skipped, withdrawn []string
	h := regionalHooks{
		unproven:   func() {},
		skip:       func(_ error, _, what string) { skipped = append(skipped, what) },
		notOffered: func(_ error, what string) { withdrawn = append(withdrawn, what) },
		complete:   func(string, string, []string, int) { t.Fatal("a withdrawn or failed scope is never complete") },
		add:        func([]asset.Asset, bool, string) {},
	}
	cfg := map[string]string{"region": "ap-south-2", "aws_access_key_id": "AKIDEXAMPLE", "aws_secret_access_key": "x"}
	for _, task := range regionalServiceTasks(context.Background(), cfg, "ap-south-2", "1", time.Now(), h) {
		task()
	}
	require.Equal(t, []string{"limited service"}, withdrawn)
	require.ElementsMatch(t, []string{"everywhere service", "denied service"}, skipped)
}

// A service the region ledger withdraws is recorded as not offered there, so
// the connector shows it as N/A rather than the withdrawal reading as a clean
// read of that service.
func TestWithdrawnServiceIsRecordedNotOffered(t *testing.T) {
	ctx, notes := standardSweep(t.Context())
	l := &regionLedger{}
	l.coreSucceeded()
	l.notOffered(sdkDNSErr("codebuild.ap-south-2.amazonaws.com", true), "codebuild service")
	tally := &sweepTally{}
	tally.started()
	tally.started()
	l.settle(2, nil, tally)
	l.warnWithdrawn(ctx, "ap-south-2")
	var res collect.Result
	notes.apply(&res)
	require.Equal(t, []collect.NotOffered{{Scope: "ap-south-2", What: "codebuild service"}}, res.NotOffered)
}

// CodeBuild and Service Catalog are not run in every commercial region: an
// NXDOMAIN for their standard host, with the region's EC2 read up, is
// withdrawn as not offered instead of holding the connector partial.
func TestRegionLimitedCatalogueEntries(t *testing.T) {
	limited := map[string]bool{
		"codebuild": true, "codebuild report groups": true, "servicecatalog": true,
		"sagemaker": true, "sagemaker monitoring": true, "bedrock agentcore": true,
	}
	seen := 0
	for _, svc := range regionalServices {
		if limited[svc.name] {
			seen++
			require.True(t, svc.regionLimited, svc.name)
		}
	}
	require.Equal(t, len(limited), seen)
}

func typed(assets []asset.Asset, typ string) []asset.Asset {
	var out []asset.Asset
	for _, a := range assets {
		if a.Type == typ {
			out = append(out, a)
		}
	}
	return out
}
