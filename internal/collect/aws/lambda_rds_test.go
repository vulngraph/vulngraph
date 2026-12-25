package aws

import (
	"context"
	"fmt"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type fakeLambda struct {
	fns  []lambdatypes.FunctionConfiguration
	urls map[string]string // functionName → URL (empty = no URL configured)
	// extraURLs adds configs beyond the one urls implies (alias URLs, AWS_IAM URLs).
	extraURLs map[string][]lambdatypes.FunctionUrlConfig
	urlErr    error // returned by ListFunctionUrlConfigs when set
}

func (f *fakeLambda) ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	return &lambda.ListFunctionsOutput{Functions: f.fns}, nil
}

func (f *fakeLambda) GetPolicy(_ context.Context, _ *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	return nil, fmt.Errorf("ResourceNotFoundException: no policy")
}

func (f *fakeLambda) ListAliases(context.Context, *lambda.ListAliasesInput, ...func(*lambda.Options)) (*lambda.ListAliasesOutput, error) {
	return &lambda.ListAliasesOutput{}, nil
}

func (f *fakeLambda) ListFunctionUrlConfigs(_ context.Context, in *lambda.ListFunctionUrlConfigsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionUrlConfigsOutput, error) {
	name := awssdk.ToString(in.FunctionName)
	if f.urlErr != nil {
		return nil, f.urlErr
	}
	var cfgs []lambdatypes.FunctionUrlConfig
	if url := f.urls[name]; url != "" {
		cfgs = append(cfgs, lambdatypes.FunctionUrlConfig{
			FunctionArn: awssdk.String("arn:aws:lambda:eu-west-1:111:function:" + name),
			FunctionUrl: awssdk.String(url),
			AuthType:    lambdatypes.FunctionUrlAuthTypeNone,
		})
	}
	return &lambda.ListFunctionUrlConfigsOutput{FunctionUrlConfigs: append(cfgs, f.extraURLs[name]...)}, nil
}

func TestCollectLambdaFunctions(t *testing.T) {
	f := &fakeLambda{fns: []lambdatypes.FunctionConfiguration{{
		FunctionName: awssdk.String("processor"),
		FunctionArn:  awssdk.String("arn:aws:lambda:eu-west-1:111:function:processor"),
		Runtime:      lambdatypes.RuntimeGo1x,
		Role:         awssdk.String("arn:aws:iam::111:role/processor-exec"),
	}}}
	got, err := collectLambdaFunctions(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "lambda_function", got[0].Type)
	require.Equal(t, "processor", got[0].Name)
	require.Equal(t, "eu-west-1", got[0].Region)
	require.Equal(t, "false", got[0].Metadata["public"]) // no URL configured
	authType, observed := got[0].Metadata["url_auth_type"]
	require.True(t, observed, "no URL is a read answer: the key is written empty so a finding for a removed URL can close")
	require.Empty(t, authType)
	require.Empty(t, got[0].Domain)
	// Execution role is captured for the executes_as edge (no extra API call).
	require.Equal(t, "arn:aws:iam::111:role/processor-exec", got[0].Metadata["exec_role"])
}

func TestCollectLambdaFunctions_WithURL(t *testing.T) {
	f := &fakeLambda{
		fns: []lambdatypes.FunctionConfiguration{{
			FunctionName: awssdk.String("api"),
			FunctionArn:  awssdk.String("arn:aws:lambda:eu-west-1:111:function:api"),
			Runtime:      lambdatypes.RuntimeGo1x,
		}},
		urls: map[string]string{
			"api": "https://abc123.lambda-url.eu-west-1.on.aws/",
		},
	}
	got, err := collectLambdaFunctions(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "abc123.lambda-url.eu-west-1.on.aws", got[0].Domain)
	require.Equal(t, "https://abc123.lambda-url.eu-west-1.on.aws/", got[0].Endpoint)
	require.Equal(t, "true", got[0].Metadata["public"])
	require.Equal(t, "NONE", got[0].Metadata["url_auth_type"])
}

type fakeRDS struct {
	dbs          []rdstypes.DBInstance
	snaps        []rdstypes.DBSnapshot
	clusterSnaps []rdstypes.DBClusterSnapshot
	// publicSnaps: snapshot IDs (DB or cluster) whose restore attribute includes "all".
	publicSnaps map[string]bool
	// attrErr: snapshot IDs whose attribute read fails.
	attrErr map[string]bool
	// inFlight / maxInFlight observe the attribute-read fan-out.
	inFlight, maxInFlight atomic.Int32
}

func (f *fakeRDS) enter() func() {
	n := f.inFlight.Add(1)
	for {
		m := f.maxInFlight.Load()
		if n <= m || f.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(time.Millisecond)
	return func() { f.inFlight.Add(-1) }
}

func (f *fakeRDS) DescribeDBClusterSnapshots(context.Context, *rds.DescribeDBClusterSnapshotsInput, ...func(*rds.Options)) (*rds.DescribeDBClusterSnapshotsOutput, error) {
	return &rds.DescribeDBClusterSnapshotsOutput{DBClusterSnapshots: f.clusterSnaps}, nil
}

func (f *fakeRDS) DescribeDBClusterSnapshotAttributes(_ context.Context, in *rds.DescribeDBClusterSnapshotAttributesInput, _ ...func(*rds.Options)) (*rds.DescribeDBClusterSnapshotAttributesOutput, error) {
	defer f.enter()()
	id := awssdk.ToString(in.DBClusterSnapshotIdentifier)
	if f.attrErr[id] {
		return nil, apiErr{code: "Throttling"}
	}
	vals := []string{}
	if f.publicSnaps[id] {
		vals = []string{"123456789012", "all"}
	}
	return &rds.DescribeDBClusterSnapshotAttributesOutput{
		DBClusterSnapshotAttributesResult: &rdstypes.DBClusterSnapshotAttributesResult{
			DBClusterSnapshotAttributes: []rdstypes.DBClusterSnapshotAttribute{
				{AttributeName: awssdk.String("restore"), AttributeValues: vals},
			},
		},
	}, nil
}

func (f *fakeRDS) DescribeDBInstances(context.Context, *rds.DescribeDBInstancesInput, ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	return &rds.DescribeDBInstancesOutput{DBInstances: f.dbs}, nil
}

func (f *fakeRDS) DescribeDBSnapshots(context.Context, *rds.DescribeDBSnapshotsInput, ...func(*rds.Options)) (*rds.DescribeDBSnapshotsOutput, error) {
	return &rds.DescribeDBSnapshotsOutput{DBSnapshots: f.snaps}, nil
}

func (f *fakeRDS) DescribeDBSnapshotAttributes(_ context.Context, in *rds.DescribeDBSnapshotAttributesInput, _ ...func(*rds.Options)) (*rds.DescribeDBSnapshotAttributesOutput, error) {
	defer f.enter()()
	if f.attrErr[awssdk.ToString(in.DBSnapshotIdentifier)] {
		return nil, apiErr{code: "Throttling"}
	}
	vals := []string{}
	if f.publicSnaps[awssdk.ToString(in.DBSnapshotIdentifier)] {
		vals = []string{"all"}
	}
	return &rds.DescribeDBSnapshotAttributesOutput{
		DBSnapshotAttributesResult: &rdstypes.DBSnapshotAttributesResult{
			DBSnapshotAttributes: []rdstypes.DBSnapshotAttribute{
				{AttributeName: awssdk.String("restore"), AttributeValues: vals},
			},
		},
	}, nil
}

func TestCollectRDSSnapshots_PublicFlag(t *testing.T) {
	f := &fakeRDS{
		snaps: []rdstypes.DBSnapshot{
			{DBSnapshotIdentifier: awssdk.String("shared"), DBSnapshotArn: awssdk.String("arn:...:snapshot:shared"), Engine: awssdk.String("postgres")},
			{DBSnapshotIdentifier: awssdk.String("private"), DBSnapshotArn: awssdk.String("arn:...:snapshot:private"), Engine: awssdk.String("postgres")},
		},
		publicSnaps: map[string]bool{"shared": true},
	}
	got, err := collectRDSSnapshots(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 2)
	byName := map[string]string{}
	for _, a := range got {
		require.Equal(t, "rds_snapshot", a.Type)
		byName[a.Name] = a.Metadata["public"]
	}
	require.Equal(t, "true", byName["shared"])
	require.Equal(t, "false", byName["private"])
}

// A failed attribute read is unknown: the public key is omitted, never
// written as "false" (which would auto-resolve a real public-snapshot finding).
func TestCollectRDSSnapshots_AttributeErrorOmitsPublic(t *testing.T) {
	f := &fakeRDS{
		snaps: []rdstypes.DBSnapshot{
			{DBSnapshotIdentifier: awssdk.String("shared"), DBSnapshotArn: awssdk.String("arn:...:snapshot:shared")},
		},
		publicSnaps: map[string]bool{"shared": true},
		attrErr:     map[string]bool{"shared": true},
	}
	got, err := collectRDSSnapshots(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1, "the snapshot itself was listed and is still emitted")
	_, present := got[0].Metadata["public"]
	require.False(t, present)
	require.Equal(t, publicAccessUnknown, got[0].Metadata["public_access"])
}

// Aurora cluster snapshots were never collected, so a cluster snapshot shared
// with "all" was invisible to the public-snapshot check.
func TestCollectRDSSnapshots_ClusterSnapshots(t *testing.T) {
	f := &fakeRDS{
		clusterSnaps: []rdstypes.DBClusterSnapshot{
			{DBClusterSnapshotIdentifier: awssdk.String("aurora-shared"), DBClusterSnapshotArn: awssdk.String("arn:aws:rds:eu-west-1:111:cluster-snapshot:aurora-shared"),
				DBClusterIdentifier: awssdk.String("orders"), Engine: awssdk.String("aurora-postgresql"), StorageEncrypted: awssdk.Bool(true)},
			{DBClusterSnapshotIdentifier: awssdk.String("aurora-unread"), DBClusterSnapshotArn: awssdk.String("arn:aws:rds:eu-west-1:111:cluster-snapshot:aurora-unread")},
		},
		publicSnaps: map[string]bool{"aurora-shared": true},
		attrErr:     map[string]bool{"aurora-unread": true},
	}
	got, err := collectRDSSnapshots(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 2)
	byName := map[string]asset.Asset{}
	for _, a := range got {
		byName[a.Name] = a
	}
	shared := byName["aurora-shared"]
	require.Equal(t, "rds_snapshot", shared.Type)
	require.Equal(t, "arn:aws:rds:eu-west-1:111:cluster-snapshot:aurora-shared", shared.ID)
	require.Equal(t, "true", shared.Metadata["public"])
	require.Equal(t, asset.PublicAccessConfirmed, shared.Metadata["public_access"])
	require.Equal(t, "cluster", shared.Metadata["snapshot_kind"])
	require.Equal(t, "orders", shared.Metadata["db_cluster"])
	require.Equal(t, "true", shared.Metadata["encrypted"])
	require.NotContains(t, byName["aurora-unread"].Metadata, "public", "an unread attribute is unknown, not private")
}

func TestCollectRDSSnapshots_BoundedConcurrency(t *testing.T) {
	f := &fakeRDS{publicSnaps: map[string]bool{}}
	for i := range 40 {
		id := fmt.Sprintf("snap-%02d", i)
		f.snaps = append(f.snaps, rdstypes.DBSnapshot{DBSnapshotIdentifier: awssdk.String(id), DBSnapshotArn: awssdk.String("arn:aws:rds:eu-west-1:111:snapshot:" + id)})
		if i%2 == 0 {
			f.publicSnaps[id] = true
		}
	}
	got, err := collectRDSSnapshots(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 40)
	for _, a := range got {
		require.Equal(t, strconv.FormatBool(f.publicSnaps[a.Name]), a.Metadata["public"], a.Name)
	}
	require.Greater(t, f.maxInFlight.Load(), int32(1), "attribute reads fan out")
	require.LessOrEqual(t, f.maxInFlight.Load(), int32(rdsSnapshotAttrConcurrency))
}

func TestCollectRDSInstances(t *testing.T) {
	f := &fakeRDS{dbs: []rdstypes.DBInstance{{
		DBInstanceIdentifier: awssdk.String("prod-db"),
		DBInstanceArn:        awssdk.String("arn:aws:rds:eu-west-1:111:db:prod-db"),
		Engine:               awssdk.String("postgres"),
		PubliclyAccessible:   awssdk.Bool(true),
		StorageEncrypted:     awssdk.Bool(true),
		Endpoint:             &rdstypes.Endpoint{Address: awssdk.String("prod-db.abc.eu-west-1.rds.amazonaws.com")},
	}}}
	got, err := collectRDSInstances(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "rds_instance", got[0].Type)
	require.Equal(t, "postgres", got[0].Metadata["engine"])
	require.Equal(t, "true", got[0].Metadata["publicly_accessible"])
	require.Contains(t, got[0].Endpoint, "rds.amazonaws.com")
}

func TestCollectLambdaFunctions_URLReadErrorLeavesAuthTypeUnknown(t *testing.T) {
	f := &fakeLambda{
		fns:    []lambdatypes.FunctionConfiguration{{FunctionName: awssdk.String("api"), FunctionArn: awssdk.String("arn:aws:lambda:eu-west-1:111:function:api")}},
		urlErr: fmt.Errorf("AccessDeniedException: not authorized"),
	}
	got, err := collectLambdaFunctions(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NotContains(t, got[0].Metadata, "url_auth_type", "an unreadable URL config must stay unknown, not read as no URL")
	require.NotContains(t, got[0].Metadata, "url_qualifiers")
}

func TestCollectLambdaFunctions_AliasURL(t *testing.T) {
	const arn = "arn:aws:lambda:eu-west-1:111:function:api"
	aliasURL := func(auth lambdatypes.FunctionUrlAuthType) lambdatypes.FunctionUrlConfig {
		return lambdatypes.FunctionUrlConfig{
			FunctionArn: awssdk.String(arn + ":live"),
			FunctionUrl: awssdk.String("https://alias123.lambda-url.eu-west-1.on.aws/"),
			AuthType:    auth,
		}
	}
	latest := map[string]string{"api": "https://latest1.lambda-url.eu-west-1.on.aws/"}
	for _, tc := range []struct {
		name       string
		urls       map[string]string
		extra      []lambdatypes.FunctionUrlConfig
		wantAuth   string
		wantPublic string
		wantQuals  string
	}{
		{"alias URL only, NONE", nil, []lambdatypes.FunctionUrlConfig{aliasURL(lambdatypes.FunctionUrlAuthTypeNone)}, "NONE", "true", "live"},
		{"LATEST URL only, NONE", latest, nil, "NONE", "true", "$LATEST"},
		{"LATEST and alias URLs, alias NONE", latest, []lambdatypes.FunctionUrlConfig{aliasURL(lambdatypes.FunctionUrlAuthTypeNone)}, "NONE", "true", "$LATEST,live"},
		{"alias URL only, AWS_IAM", nil, []lambdatypes.FunctionUrlConfig{aliasURL(lambdatypes.FunctionUrlAuthTypeAwsIam)}, "AWS_IAM", "false", "live"},
		{"no URLs", nil, nil, "", "false", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLambda{
				fns:       []lambdatypes.FunctionConfiguration{{FunctionName: awssdk.String("api"), FunctionArn: awssdk.String(arn)}},
				urls:      tc.urls,
				extraURLs: map[string][]lambdatypes.FunctionUrlConfig{"api": tc.extra},
			}
			got, err := collectLambdaFunctions(context.Background(), f, "eu-west-1", "111", time.Now())
			require.NoError(t, err)
			require.Len(t, got, 1)
			authType, observed := got[0].Metadata["url_auth_type"]
			require.True(t, observed, "a successful list is an observation, even when empty")
			require.Equal(t, tc.wantAuth, authType)
			require.Equal(t, tc.wantPublic, got[0].Metadata["public"])
			require.Equal(t, tc.wantQuals, got[0].Metadata["url_qualifiers"])
		})
	}
}

func TestCollectLambdaFunctions_URLsPaginate(t *testing.T) {
	f := &pagedURLLambda{fakeLambda: fakeLambda{fns: []lambdatypes.FunctionConfiguration{{FunctionName: awssdk.String("api")}}}}
	got, err := collectLambdaFunctions(context.Background(), f, "eu-west-1", "111", time.Now())
	require.NoError(t, err)
	require.Equal(t, "NONE", got[0].Metadata["url_auth_type"], "a NONE URL on page two must be seen")
	require.Equal(t, 2, f.calls)
}

// pagedURLLambda serves an AWS_IAM URL on page one and a NONE alias URL on page two.
type pagedURLLambda struct {
	fakeLambda
	calls int
}

func (p *pagedURLLambda) ListFunctionUrlConfigs(_ context.Context, in *lambda.ListFunctionUrlConfigsInput, _ ...func(*lambda.Options)) (*lambda.ListFunctionUrlConfigsOutput, error) {
	p.calls++
	if in.Marker == nil {
		return &lambda.ListFunctionUrlConfigsOutput{
			NextMarker:         awssdk.String("p2"),
			FunctionUrlConfigs: []lambdatypes.FunctionUrlConfig{{AuthType: lambdatypes.FunctionUrlAuthTypeAwsIam}},
		}, nil
	}
	return &lambda.ListFunctionUrlConfigsOutput{
		FunctionUrlConfigs: []lambdatypes.FunctionUrlConfig{{AuthType: lambdatypes.FunctionUrlAuthTypeNone}},
	}, nil
}
