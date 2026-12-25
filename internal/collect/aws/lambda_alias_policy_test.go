package aws

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// lambdaAliasPolicies serves one function whose URLs live on the given
// qualifiers, with a resource policy per qualifier ("" is the unqualified one).
// A qualifier missing from policies has no policy (ResourceNotFound); one in
// denied refuses the read.
type lambdaAliasPolicies struct {
	urlQualifiers []string
	aliases       []string // aliases beyond the URL qualifiers
	aliasErr      error
	urlErr        error
	policies      map[string]string
	denied        map[string]bool
	asked         []string
}

func (l *lambdaAliasPolicies) ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	return &lambda.ListFunctionsOutput{Functions: []lambdatypes.FunctionConfiguration{{
		FunctionName: awssdk.String("webhook"),
		FunctionArn:  awssdk.String("arn:aws:lambda:eu-west-1:111111111111:function:webhook"),
	}}}, nil
}

func (l *lambdaAliasPolicies) ListFunctionUrlConfigs(context.Context, *lambda.ListFunctionUrlConfigsInput, ...func(*lambda.Options)) (*lambda.ListFunctionUrlConfigsOutput, error) {
	if l.urlErr != nil {
		return nil, l.urlErr
	}
	var cfgs []lambdatypes.FunctionUrlConfig
	for _, q := range l.urlQualifiers {
		arn := "arn:aws:lambda:eu-west-1:111111111111:function:webhook"
		if q != "$LATEST" {
			arn += ":" + q
		}
		cfgs = append(cfgs, lambdatypes.FunctionUrlConfig{
			FunctionArn: awssdk.String(arn),
			FunctionUrl: awssdk.String("https://" + q + ".lambda-url.eu-west-1.on.aws/"),
			AuthType:    lambdatypes.FunctionUrlAuthTypeNone,
		})
	}
	return &lambda.ListFunctionUrlConfigsOutput{FunctionUrlConfigs: cfgs}, nil
}

func (l *lambdaAliasPolicies) ListAliases(context.Context, *lambda.ListAliasesInput, ...func(*lambda.Options)) (*lambda.ListAliasesOutput, error) {
	if l.aliasErr != nil {
		return nil, l.aliasErr
	}
	out := &lambda.ListAliasesOutput{}
	for _, q := range append(slices.Clone(l.urlQualifiers), l.aliases...) {
		if q != "$LATEST" {
			out.Aliases = append(out.Aliases, lambdatypes.AliasConfiguration{Name: awssdk.String(q)})
		}
	}
	return out, nil
}

func (l *lambdaAliasPolicies) GetPolicy(_ context.Context, in *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	q := awssdk.ToString(in.Qualifier)
	l.asked = append(l.asked, q)
	if l.denied[q] {
		return nil, fmt.Errorf("AccessDeniedException: not authorized to perform lambda:GetPolicy")
	}
	doc, ok := l.policies[q]
	if !ok {
		return nil, &lambdatypes.ResourceNotFoundException{Message: awssdk.String("no policy")}
	}
	return &lambda.GetPolicyOutput{Policy: awssdk.String(doc)}, nil
}

const publicURLPolicy = `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl",
	"Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}]}`

// The regression: a function URL on an alias is authorised by the alias's own
// policy. The unqualified GetPolicy found no policy (ResourceNotFound) and the
// function graded public_access=none, so an unauthenticated public endpoint
// had no internet edge and no aws-lambda-public-access finding.
func TestCollectLambda_AliasURLPolicyIsRead(t *testing.T) {
	for _, tc := range []struct {
		name     string
		client   *lambdaAliasPolicies
		want     string
		wantRead []string
	}{
		{"public policy on the alias", &lambdaAliasPolicies{
			urlQualifiers: []string{"live"}, policies: map[string]string{"live": publicURLPolicy},
		}, asset.PublicAccessConfirmed, []string{"", "live"}},
		{"no policy anywhere is an observation", &lambdaAliasPolicies{
			urlQualifiers: []string{"live"},
		}, asset.PublicAccessNone, []string{"", "live"}},
		{"unread alias policy is a candidate, never none", &lambdaAliasPolicies{
			urlQualifiers: []string{"live"}, denied: map[string]bool{"live": true},
		}, asset.PublicAccessPossible, []string{"", "live"}},
		{"$LATEST URL reads only the unqualified policy", &lambdaAliasPolicies{
			urlQualifiers: []string{"$LATEST"}, policies: map[string]string{"": publicURLPolicy},
		}, asset.PublicAccessConfirmed, []string{""}},
		{"public alias policy without a URL is public", &lambdaAliasPolicies{
			aliases: []string{"prod"}, policies: map[string]string{"prod": `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction"}]}`},
		}, asset.PublicAccessConfirmed, []string{"", "prod"}},
		{"unread alias listing is never none", &lambdaAliasPolicies{
			aliasErr: fmt.Errorf("AccessDeniedException: lambda:ListAliases"),
		}, "", []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := collectLambdaFunctions(context.Background(), tc.client, "eu-west-1", "111111111111", time.Now())
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, tc.want, got[0].Metadata["public_access"])
			require.Equal(t, tc.wantRead, tc.client.asked)
		})
	}
}

// A URL listing that failed names no alias, so no alias policy was read: the
// function cannot be graded not public on the unqualified policy alone.
func TestCollectLambda_UnreadURLListingIsNotGradedNone(t *testing.T) {
	client := &lambdaAliasPolicies{urlErr: fmt.Errorf("AccessDeniedException: lambda:ListFunctionUrlConfigs")}
	got, err := collectLambdaFunctions(context.Background(), client, "eu-west-1", "111111111111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NotContains(t, got[0].Metadata, "public_access")
}

// A VPC function's security groups are its ENI membership. Only VpcId and
// SubnetIds were read, so a VPC Lambda had no connected_via_sg edge and its
// groups were pruned from the graph as memberless.
func TestCollectLambda_RecordsVPCSecurityGroups(t *testing.T) {
	client := lambdaEnvListing{fns: []lambdatypes.FunctionConfiguration{
		{
			FunctionName: awssdk.String("in-vpc"),
			FunctionArn:  awssdk.String("arn:aws:lambda:eu-west-1:111111111111:function:in-vpc"),
			VpcConfig: &lambdatypes.VpcConfigResponse{
				VpcId:            awssdk.String("vpc-0example"),
				SubnetIds:        []string{"subnet-0a"},
				SecurityGroupIds: []string{"sg-0example1", "sg-0example2"},
			},
		},
		{
			FunctionName: awssdk.String("no-vpc"),
			FunctionArn:  awssdk.String("arn:aws:lambda:eu-west-1:111111111111:function:no-vpc"),
		},
	}}
	got, err := collectLambdaFunctions(context.Background(), client, "eu-west-1", "111111111111", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "sg-0example1,sg-0example2", got[0].Metadata["security_groups"])
	sgs, observed := got[1].Metadata["security_groups"]
	require.True(t, observed, "a function outside a VPC is observed to have no groups")
	require.Empty(t, sgs)
}
