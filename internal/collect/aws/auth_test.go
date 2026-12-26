package aws

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/require"
)

func TestBaseConfig_RequiresRegion(t *testing.T) {
	_, err := baseConfig(context.Background(), map[string]string{})
	require.ErrorContains(t, err, "region is required")
}

func TestBaseConfig_RequiresSomeCredential(t *testing.T) {
	// region but no keys and no role — nothing to authenticate with.
	_, err := baseConfig(context.Background(), map[string]string{"region": "eu-west-1"})
	require.ErrorContains(t, err, "role_arn or aws_access_key_id is required")
}

// RoleConfig is BaseConfig without the stored-credential demand: the ambient
// identity alone is a valid base, and role_arn is layered on when set. No
// credential is retrieved, so no AWS call is made.
func TestRoleConfig_AmbientOrRole(t *testing.T) {
	_, err := RoleConfig(t.Context(), map[string]string{})
	require.ErrorContains(t, err, "region is required")
	ambient, err := RoleConfig(t.Context(), map[string]string{"region": "eu-west-1"})
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", ambient.Region)
	role, err := RoleConfig(t.Context(), map[string]string{
		"region": "eu-west-1", "role_arn": "arn:aws:iam::111111111111:role/vulngraph-eks-reader", "external_id": "ext",
	})
	require.NoError(t, err)
	_, assumed := role.Credentials.(*awssdk.CredentialsCache)
	require.True(t, assumed, "role_arn installs the cached assume-role provider")
}

func TestBaseConfig_StaticKeyNeedsSecret(t *testing.T) {
	_, err := baseConfig(context.Background(), map[string]string{
		"region":            "eu-west-1",
		"aws_access_key_id": "AKIA...",
	})
	require.ErrorContains(t, err, "aws_secret_access_key required")
}

func TestBaseConfig_StaticKeysAccepted(t *testing.T) {
	cfg, err := baseConfig(context.Background(), map[string]string{
		"region":                "eu-west-1",
		"aws_access_key_id":     "AKIATEST",
		"aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", cfg.Region)
}

func TestBaseConfig_RoleOnlyAccepted(t *testing.T) {
	// OIDC path: a role to assume, base identity from the default chain.
	cfg, err := baseConfig(context.Background(), map[string]string{
		"region":   "eu-west-1",
		"role_arn": "arn:aws:iam::123456789012:role/GraphReadOnly",
	})
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", cfg.Region)
}

func TestBaseConfig_StaticBasePlusRoleAssumption(t *testing.T) {
	// The hub-and-spoke model: static hub keys + assume a member-account role.
	cfg, err := baseConfig(context.Background(), map[string]string{
		"region":                "eu-west-1",
		"aws_access_key_id":     "AKIAHUB",
		"aws_secret_access_key": "hubsecret",
		"role_arn":              "arn:aws:iam::999988887777:role/GraphReadOnly",
	})
	require.NoError(t, err)
	require.Equal(t, "eu-west-1", cfg.Region)
	require.NotNil(t, cfg.Credentials) // assume-role provider installed
}

// Within one sweep every region shares the same credentials provider (one
// AssumeRole for the whole sweep), while each config targets its own region.
func TestBaseConfig_CachedPerSweep(t *testing.T) {
	ctx := withConfigCache(context.Background())
	base := map[string]string{
		"aws_access_key_id":     "AKIAHUB",
		"aws_secret_access_key": "hubsecret",
		"role_arn":              "arn:aws:iam::999988887777:role/GraphReadOnly",
	}
	euw1, err := baseConfig(ctx, withRegion(base, "eu-west-1"))
	require.NoError(t, err)
	use1, err := baseConfig(ctx, withRegion(base, "us-east-1"))
	require.NoError(t, err)

	require.Equal(t, "eu-west-1", euw1.Region)
	require.Equal(t, "us-east-1", use1.Region)
	require.Same(t, euw1.Credentials, use1.Credentials, "one credentials cache per sweep")

	other, err := baseConfig(withConfigCache(context.Background()), withRegion(base, "eu-west-1"))
	require.NoError(t, err)
	require.NotSame(t, euw1.Credentials, other.Credentials, "a new sweep never reuses a previous sweep's credentials")
}

// A failed build is not cached.
func TestBaseConfig_CacheDoesNotKeepFailures(t *testing.T) {
	ctx := withConfigCache(context.Background())
	_, err := baseConfig(ctx, map[string]string{"region": "eu-west-1"})
	require.Error(t, err)
	_, err = baseConfig(ctx, map[string]string{"region": "eu-west-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "s"})
	require.NoError(t, err)
}

// An endpoint that takes the request and never answers fails the attempt once
// the connection has been silent for awsReadTimeout, instead of holding the
// call (and the region, and the sweep) until the collection deadline.
func TestBaseConfig_SilentEndpointFailsFast(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	noNetworkCfg(t)
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	prev := awsReadTimeout
	awsReadTimeout = 100 * time.Millisecond
	t.Cleanup(func() { awsReadTimeout = prev })

	cfg, err := buildConfig(t.Context(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	started := time.Now()
	_, err = ec2.NewFromConfig(cfg).DescribeRegions(ctx, &ec2.DescribeRegionsInput{})

	var timeout *awshttp.ResponseTimeoutError
	require.ErrorAs(t, err, &timeout)
	require.Less(t, time.Since(started), 5*time.Second, "the attempt gave up on the silent connection, not at the caller's deadline")
}

// readWindow is the idle-read window of a client the collector built.
func readWindow(t *testing.T, c awssdk.HTTPClient) time.Duration {
	t.Helper()
	b, ok := c.(*awshttp.BuildableClient)
	require.True(t, ok, "%T", c)
	d, set := b.GetReadTimeout()
	require.True(t, set)
	return d
}

// windowOf is the window one call's options give it on the collector's client.
func windowOf(t *testing.T, opts []func(*iam.Options)) time.Duration {
	t.Helper()
	o := iam.Options{HTTPClient: awsHTTPClient()}
	for _, fn := range opts {
		fn(&o)
	}
	return readWindow(t, o.HTTPClient)
}

// A per-call option gives one call the long window; the client and every
// other call keep the minute. Only the collector's own client is swapped:
// the SDK's default, a *BuildableClient as well, and a protocol fixture's are
// left alone.
func TestSlowReads(t *testing.T) {
	cfg, err := buildConfig(t.Context(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	require.Equal(t, awsReadTimeout, readWindow(t, cfg.HTTPClient))
	require.Equal(t, awsReadTimeout, readWindow(t, iam.NewFromConfig(cfg).Options().HTTPClient))
	require.Equal(t, slowReadTimeout, windowOf(t, []func(*iam.Options){slowIAMReads}))
	require.Equal(t, slowReadTimeout, readWindow(t, withSlowReads(cfg.HTTPClient)))

	// AWS_CA_BUNDLE's root CAs reach the collector's client, and the slow
	// copy keeps them.
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tlsSrv.Close)
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600))
	t.Setenv("AWS_CA_BUNDLE", bundle)
	withCA, err := buildConfig(t.Context(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	slow, ok := withSlowReads(withCA.HTTPClient).(*awshttp.BuildableClient)
	require.True(t, ok)
	require.Equal(t, slowReadTimeout, readWindow(t, slow))
	require.NotNil(t, slow.GetTransport().TLSClientConfig.RootCAs, "the slow copy keeps the bundle's root CAs")

	sdkDefault := awshttp.NewBuildableClient()
	require.Same(t, sdkDefault, withSlowReads(sdkDefault))
	fixture := &http.Client{}
	require.Same(t, fixture, withSlowReads(fixture))
}

// slowCallRecorder records the options each IAM call was made with.
type slowCallRecorder struct {
	iamAccountWideAPI
	opts map[string][]func(*iam.Options)
}

func (r *slowCallRecorder) GetAccountAuthorizationDetails(_ context.Context, _ *iam.GetAccountAuthorizationDetailsInput, opts ...func(*iam.Options)) (*iam.GetAccountAuthorizationDetailsOutput, error) {
	r.opts["GetAccountAuthorizationDetails"] = opts
	return &iam.GetAccountAuthorizationDetailsOutput{}, nil
}

func (r *slowCallRecorder) ListVirtualMFADevices(context.Context, *iam.ListVirtualMFADevicesInput, ...func(*iam.Options)) (*iam.ListVirtualMFADevicesOutput, error) {
	return &iam.ListVirtualMFADevicesOutput{}, nil
}

func (r *slowCallRecorder) GenerateCredentialReport(_ context.Context, _ *iam.GenerateCredentialReportInput, opts ...func(*iam.Options)) (*iam.GenerateCredentialReportOutput, error) {
	r.opts["GenerateCredentialReport"] = opts
	return &iam.GenerateCredentialReportOutput{State: iamtypes.ReportStateTypeComplete}, nil
}

func (r *slowCallRecorder) GetCredentialReport(_ context.Context, _ *iam.GetCredentialReportInput, opts ...func(*iam.Options)) (*iam.GetCredentialReportOutput, error) {
	r.opts["GetCredentialReport"] = opts
	return &iam.GetCredentialReportOutput{}, nil
}

// The account-wide reads are the calls made with the long window.
func TestSlowReads_OnlyTheAccountWideCalls(t *testing.T) {
	r := &slowCallRecorder{opts: map[string][]func(*iam.Options){}}
	_, _, _ = readAuthorizationDetails(t.Context(), r, "111122223333", time.Now())
	credentialReport(t.Context(), r)
	for _, call := range []string{"GetAccountAuthorizationDetails", "GenerateCredentialReport", "GetCredentialReport"} {
		require.Contains(t, r.opts, call)
		require.Equal(t, slowReadTimeout, windowOf(t, r.opts[call]), call)
	}
}

// The idle-read window starts when a connection goes back to the pool, so a
// request on a connection that idled most of it would time out before a
// prompt-enough answer. Idle connections are dropped at half the window: the
// second request here gets a fresh connection and its full window.
func TestBaseConfig_PooledConnectionKeepsHalfTheWindow(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 2 {
			time.Sleep(300 * time.Millisecond)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	noNetworkCfg(t)
	prev := awsReadTimeout
	awsReadTimeout = 500 * time.Millisecond
	t.Cleanup(func() { awsReadTimeout = prev })

	cfg, err := buildConfig(t.Context(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	get := func() error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, nil)
		require.NoError(t, err)
		resp, err := cfg.HTTPClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.ReadAll(resp.Body)
		return err
	}
	require.NoError(t, get())
	time.Sleep(350 * time.Millisecond) // idle past half the window: 350+300 ms of silence > 500 ms on a reused connection
	require.NoError(t, get(), "the idle connection was dropped, so the slow answer arrives on a fresh one within its window")
}

func TestConnectorAccount(t *testing.T) {
	require.Equal(t, "111111111111", ConnectorAccount(map[string]string{"account_id": "111111111111", "role_arn": "arn:aws:iam::222222222222:role/x"}))
	require.Equal(t, "222222222222", ConnectorAccount(map[string]string{"role_arn": "arn:aws:iam::222222222222:role/GraphReadOnly"}))
	require.Equal(t, "333333333333", ConnectorAccount(map[string]string{"role_arn": "arn:aws-cn:iam::333333333333:role/r"}))
	require.Empty(t, ConnectorAccount(map[string]string{"aws_access_key_id": "AKIA"}))
	require.Empty(t, ConnectorAccount(map[string]string{"role_arn": "not-an-arn"}))
}
