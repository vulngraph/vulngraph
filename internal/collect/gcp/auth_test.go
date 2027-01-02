package gcp

import (
	"context"
	"testing"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"github.com/stretchr/testify/require"
)

func TestClientOptionsValidation(t *testing.T) {
	for _, tc := range []struct{ mode, json, want string }{
		{"bad", "", "bad"},
		{"service_account_json", "", "service_account_json"},
		{"service_account_json", `{"type":"external_account"}`, "service_account_json"},
		{"service_account_json", `{"type":"service_account","token_uri":"https://example.com/token"}`, "token_uri"},
		{"workload_identity_aws", "", "workload_identity_audience"},
		{"workload_identity_oidc", "", "workload_identity_audience"},
	} {
		t.Run(tc.mode+tc.json, func(t *testing.T) {
			_, err := ClientOptions(t.Context(), map[string]string{"auth_mode": tc.mode, "service_account_json": tc.json})
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestImpersonationURLValidation(t *testing.T) {
	require.True(t, validImpersonationURL(ImpersonationURL("test@example.iam.gserviceaccount.com")))
	for _, value := range []string{
		"http://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@example.iam.gserviceaccount.com:generateAccessToken",
		"https://iamcredentials.googleapis.com.evil.example/v1/projects/-/serviceAccounts/test@example.iam.gserviceaccount.com:generateAccessToken",
		"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@example.iam.gserviceaccount.com:generateAccessToken?x=1",
	} {
		require.False(t, validImpersonationURL(value))
	}
}

func TestClientOptionsAmbientDoesNotLoadADC(t *testing.T) {
	opts, err := ClientOptions(t.Context(), nil)
	require.NoError(t, err)
	require.Empty(t, opts)
	opts, err = ClientOptions(t.Context(), map[string]string{"quota_project": "quota"})
	require.NoError(t, err)
	require.Len(t, opts, 1)
	ctx := withClientOptions(context.Background(), opts)
	require.Len(t, clientOptions(ctx), 1)
	for _, cfg := range []map[string]string{
		{"service_account_json": `{"type":"service_account"}`},
		{"auth_mode": "ambient", "workload_identity_audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/p"},
	} {
		_, err := ClientOptions(t.Context(), cfg)
		require.ErrorContains(t, err, "without explicit auth_mode")
		_, err = TokenSource(t.Context(), cfg)
		require.ErrorContains(t, err, "without explicit auth_mode")
	}
}

func TestWorkloadOptions(t *testing.T) {
	for _, mode := range []string{"workload_identity_aws", "workload_identity_oidc"} {
		t.Run(mode, func(t *testing.T) {
			cfg := map[string]string{"auth_mode": mode, "workload_identity_audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider", "impersonate_service_account": "test@example.iam.gserviceaccount.com", "quota_project": "quota", "aws_region": "eu-west-1"}
			opts, err := ClientOptions(t.Context(), cfg)
			require.NoError(t, err)
			require.Len(t, opts, 2)
			_, err = TokenSource(t.Context(), cfg)
			require.NoError(t, err)
		})
	}
	require.Equal(t, "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/test@example.iam.gserviceaccount.com:generateAccessToken", ImpersonationURL("test@example.iam.gserviceaccount.com"))
}

func TestAWSCredentialsProvider(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "example-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "example-secret")
	t.Setenv("AWS_SESSION_TOKEN", "example-session")
	cfg, err := awsconfig.LoadDefaultConfig(t.Context(), awsconfig.WithRegion("eu-west-1"))
	require.NoError(t, err)
	provider := &awsCredentialsProvider{cfg: cfg}
	region, err := provider.AwsRegion(t.Context(), nil)
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", region)
	creds, err := provider.AwsSecurityCredentials(t.Context(), nil)
	require.NoError(t, err)
	require.Equal(t, "example-key", creds.AccessKeyID)
	require.Equal(t, "example-secret", creds.SecretAccessKey)
	require.Equal(t, "example-session", creds.SessionToken)
}
