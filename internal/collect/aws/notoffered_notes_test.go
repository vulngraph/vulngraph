package aws

import (
	"context"
	"fmt"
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

// An operation a service does not implement withdraws no whole service: a
// task that failed on it (EMR's security configurations after its clusters
// listed) is a named skip, so the sweep stays partial and nothing it listed
// is dropped as N/A. The same holds for an AccessDenied.
func TestUnsupportedOperationInATaskIsANamedSkip(t *testing.T) {
	saved := regionalServices
	t.Cleanup(func() { regionalServices = saved })
	host := func(string) string { return "x.ap-south-2.amazonaws.com" }
	failing := func(err error) regionalFn {
		return whole(func(context.Context, map[string]string, string, string, time.Time) ([]asset.Asset, error) {
			return nil, err
		})
	}
	laterCall := fmt.Errorf("collectEMR: ListSecurityConfigurations: %w", apiResponseErr(400, "UnknownOperationException", ""))
	regionalServices = []regionalService{
		{name: "limited", host: host, regionLimited: true, family: "x:things", types: []string{"x_thing"}, fn: failing(laterCall)},
		{name: "denied", host: host, regionLimited: true, family: "x:denied", types: []string{"x_thing"}, fn: failing(apiResponseErr(400, "AccessDeniedException", ""))},
	}
	var skipped, withdrawn []string
	h := regionalHooks{
		unproven:   func() {},
		skip:       func(_ error, _, what string) { skipped = append(skipped, what) },
		notOffered: func(_ error, what string) { withdrawn = append(withdrawn, what) },
		complete:   func(string, string, []string, int) { t.Fatal("a failed scope is never complete") },
		add:        func([]asset.Asset, bool, string) {},
	}
	ctx, _ := standardSweep(t.Context())
	cfg := map[string]string{"region": "ap-south-2", "aws_access_key_id": "AKIDEXAMPLE", "aws_secret_access_key": "x"}
	for _, task := range regionalServiceTasks(ctx, cfg, "ap-south-2", "1", time.Now(), h) {
		task()
	}
	require.Empty(t, withdrawn)
	require.ElementsMatch(t, []string{"limited service", "denied service"}, skipped)
}

// A task one of whose listings the region does not offer proves complete
// exactly the types it read: the N/A listing read nothing, so the rows stored
// for its type are kept, never retired as deleted, while the sibling types
// it did read are reconciled as usual. A task whose every listing is N/A
// proves nothing; one with no N/A listing is complete as before.
func TestNotOfferedListingLeavesOnlyItsTypesIncomplete(t *testing.T) {
	saved := regionalServices
	t.Cleanup(func() { regionalServices = saved })
	host := func(string) string { return "x.ap-south-2.amazonaws.com" }
	unknownOp := apiResponseErr(400, "UnknownOperationException", "")
	regionalServices = []regionalService{
		{name: "part n/a", host: host, regionLimited: true, family: "x:part", types: []string{"x_a", "x_b"},
			fn: whole(func(ctx context.Context, _ map[string]string, region, _ string, _ time.Time) ([]asset.Asset, error) {
				if _, err := offeredOrNone(ctx, region, "x b listing", "x_b", []string(nil), unknownOp); err != nil {
					return nil, err
				}
				return []asset.Asset{{ID: "a1", Type: "x_a", Region: "ap-south-2"}}, nil
			})},
		{name: "all n/a", host: host, regionLimited: true, family: "x:none", types: []string{"x_d"},
			fn: whole(func(ctx context.Context, _ map[string]string, region, _ string, _ time.Time) ([]asset.Asset, error) {
				_, err := offeredOrNone(ctx, region, "x d listing", "x_d", []string(nil), unknownOp)
				return nil, err
			})},
		{name: "whole", host: host, family: "x:whole", types: []string{"x_c"},
			fn: whole(func(context.Context, map[string]string, string, string, time.Time) ([]asset.Asset, error) {
				return []asset.Asset{{ID: "c1", Type: "x_c", Region: "ap-south-2"}}, nil
			})},
	}
	type claim struct {
		types []string
		n     int
	}
	completed := map[string]claim{}
	added := 0
	h := regionalHooks{
		unproven:   func() {},
		skip:       func(err error, _, what string) { t.Fatalf("%s skipped: %v", what, err) },
		notOffered: func(error, string) {},
		complete:   func(_, family string, types []string, n int) { completed[family] = claim{types, n} },
		add:        func(a []asset.Asset, _ bool, _ string) { added += len(a) },
	}
	ctx, _ := standardSweep(t.Context())
	cfg := map[string]string{"region": "ap-south-2", "aws_access_key_id": "AKIDEXAMPLE", "aws_secret_access_key": "x"}
	for _, task := range regionalServiceTasks(ctx, cfg, "ap-south-2", "1", time.Now(), h) {
		task()
	}
	require.Equal(t, 2, added, "what was listed is kept")
	require.Equal(t, map[string]claim{
		"x:part":  {types: []string{"x_a"}, n: 1},
		"x:whole": {types: []string{"x_c"}, n: 1},
	}, completed, "the read sibling type is complete; the N/A type, and a task of N/A types only, are not")
	require.Equal(t, []string{"x_a", "x_b"}, regionalServices[0].types, "the catalogue entry itself is untouched")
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
