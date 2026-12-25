package aws

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/stretchr/testify/require"
)

func TestLambdaSecretEnv(t *testing.T) {
	envOf := func(vars map[string]string) lambdatypes.FunctionConfiguration {
		return lambdatypes.FunctionConfiguration{Environment: &lambdatypes.EnvironmentResponse{Variables: vars}}
	}
	for _, tc := range []struct {
		name   string
		fn     lambdatypes.FunctionConfiguration
		want   []string
		wantOK bool
	}{
		{"no environment is an empty observation", lambdatypes.FunctionConfiguration{}, nil, true},
		{"unreadable environment is unknown", lambdatypes.FunctionConfiguration{
			Environment: &lambdatypes.EnvironmentResponse{Error: &lambdatypes.EnvironmentError{ErrorCode: awssdk.String("AccessDeniedException")}},
		}, nil, false},
		{"static AWS credential", envOf(map[string]string{"AWS_ACCESS_KEY_ID": "AKIAXXXXXXXXXXXXXXXX", "STAGE": "prod"}), []string{"AWS_ACCESS_KEY_ID"}, true},
		{"secret-named literal", envOf(map[string]string{"DB_PASSWORD": "hunter2hunter2", "TABLE": "orders"}), []string{"DB_PASSWORD"}, true},
		{"reference to a secret is not a secret", envOf(map[string]string{"DB_PASSWORD": "arn:aws:secretsmanager:eu-west-1:111122223333:secret:db", "TOKEN_FILE": "/run/token"}), nil, true},
		{"short placeholder is not a secret", envOf(map[string]string{"API_KEY": "changeme"}), nil, true},
		{"sorted names", envOf(map[string]string{"B_TOKEN": "aaaaaaaaaaaaaaaa", "A_SECRET": "aaaaaaaaaaaaaaaa"}), []string{"A_SECRET", "B_TOKEN"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := lambdaSecretEnv(tc.fn)
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.want, got)
		})
	}
}

// lambdaEnvListing serves a fixed ListFunctions page and no URL or policy.
type lambdaEnvListing struct {
	fns []lambdatypes.FunctionConfiguration
}

func (l lambdaEnvListing) ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	return &lambda.ListFunctionsOutput{Functions: l.fns}, nil
}

func (lambdaEnvListing) ListFunctionUrlConfigs(context.Context, *lambda.ListFunctionUrlConfigsInput, ...func(*lambda.Options)) (*lambda.ListFunctionUrlConfigsOutput, error) {
	return &lambda.ListFunctionUrlConfigsOutput{}, nil
}

func (lambdaEnvListing) GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	return nil, &lambdatypes.ResourceNotFoundException{Message: awssdk.String("no policy")}
}

func (lambdaEnvListing) ListAliases(context.Context, *lambda.ListAliasesInput, ...func(*lambda.Options)) (*lambda.ListAliasesOutput, error) {
	return &lambda.ListAliasesOutput{}, nil
}

var _ lambdaAPI = lambdaEnvListing{}

func TestCollectLambdaFunctions_SecretEnvNamesOnly(t *testing.T) {
	const secretValue = "s3cr3t-value-that-must-never-be-stored"
	fn := func(name string, env *lambdatypes.EnvironmentResponse) lambdatypes.FunctionConfiguration {
		return lambdatypes.FunctionConfiguration{
			FunctionName: awssdk.String(name),
			FunctionArn:  awssdk.String(fmt.Sprintf("arn:aws:lambda:eu-west-1:111122223333:function:%s", name)),
			Environment:  env,
		}
	}
	client := lambdaEnvListing{fns: []lambdatypes.FunctionConfiguration{
		fn("leaky", &lambdatypes.EnvironmentResponse{Variables: map[string]string{"DB_PASSWORD": secretValue, "STAGE": "prod"}}),
		fn("clean", nil),
		fn("unreadable", &lambdatypes.EnvironmentResponse{Error: &lambdatypes.EnvironmentError{ErrorCode: awssdk.String("AccessDeniedException")}}),
	}}

	assets, err := collectLambdaFunctions(context.Background(), client, "eu-west-1", "111122223333", time.Now())
	require.NoError(t, err)
	require.Len(t, assets, 3)

	byName := map[string]map[string]string{}
	for _, a := range assets {
		byName[a.Name] = a.Metadata
		for k, v := range a.Metadata {
			require.False(t, strings.Contains(v, secretValue), "metadata %q holds a secret value", k)
		}
	}
	require.Equal(t, "DB_PASSWORD", byName["leaky"]["plaintext_secret_env"])
	require.Contains(t, byName["clean"], "plaintext_secret_env")
	require.Empty(t, byName["clean"]["plaintext_secret_env"], "no variables is an observation: an empty list")
	require.NotContains(t, byName["unreadable"], "plaintext_secret_env", "an unreadable environment is unknown, never clean")
}
