package aws

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
)

// BaseConfig is the exported form of baseConfig for use outside the collector package.
func BaseConfig(ctx context.Context, cfg map[string]string) (awssdk.Config, error) {
	return baseConfig(ctx, cfg)
}

// ConnectorAccount is the AWS account an AWS connector reads: an explicit
// account_id, else the account of the role it assumes
// ("arn:aws:iam::<account>:role/<name>"), else "" (unknown).
func ConnectorAccount(cfg map[string]string) string {
	if a := strings.TrimSpace(cfg["account_id"]); a != "" {
		return a
	}
	parts := strings.Split(cfg["role_arn"], ":")
	if len(parts) >= 6 && parts[0] == "arn" && parts[2] == "iam" {
		return parts[4]
	}
	return ""
}

// baseConfig builds the AWS SDK config for a connector.
//
// It composes three independent dimensions:
//
//	base identity   — where the initial credentials come from:
//	                  static keys (aws_access_key_id/secret) if present,
//	                  otherwise the default chain (OIDC web-identity on GKE).
//	hub hop         — if hub_role_arn is set (an aws_org child whose hub trusts
//	                  a principal, ADR 091), the base identity first assumes
//	                  the hub role.
//	role assumption — if role_arn is set, the base (or hub) identity assumes it.
//
// This uses a hub-and-spoke model: the hub identity (the base identity, or
// the hub role it assumes) assumes GraphReadOnly in each member account
// (role_arn). It also
// supports the pure OIDC path (no static keys) and the direct
// static-key path (a profile with its own keys and no role to assume).
//
// region is always required.
//
// Inside a Collect call (withConfigCache) the config is built once per sweep
// and copied per region: every collector in every region shares one
// credentials cache, so a role_arn connector assumes its role once per sweep
// instead of once per collector per region (~300 AssumeRole calls).
func baseConfig(ctx context.Context, cfg map[string]string) (awssdk.Config, error) {
	region := cfg["region"]
	if region == "" {
		return awssdk.Config{}, fmt.Errorf("baseConfig: region is required")
	}
	if c, ok := ctx.Value(configCacheKey{}).(*configCache); ok {
		return c.get(ctx, cfg, region)
	}
	return buildConfig(ctx, cfg)
}

// configCacheKey carries a sweep's *configCache on the context.
type configCacheKey struct{}

// configCache holds one sweep's AWS config. It lives on the Collect call's
// context, so it can never leak credentials across connectors or sweeps.
type configCache struct {
	mu   sync.Mutex
	base *awssdk.Config
}

// withConfigCache scopes a config cache to one Collect call.
// It also scopes the sweep's shared listings (sweepmemo.go).
func withConfigCache(ctx context.Context) context.Context {
	ctx = context.WithValue(ctx, sweepMemoKey{}, &sweepMemo{})
	return context.WithValue(ctx, configCacheKey{}, &configCache{})
}

// get returns the sweep's config retargeted at region. A failed build is not
// cached, so the next caller retries it.
func (c *configCache) get(ctx context.Context, cfg map[string]string, region string) (awssdk.Config, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.base == nil {
		built, err := buildConfig(ctx, cfg)
		if err != nil {
			return awssdk.Config{}, err
		}
		c.base = &built
	}
	out := c.base.Copy()
	out.Region = region
	return out, nil
}

func buildConfig(ctx context.Context, cfg map[string]string) (awssdk.Config, error) {
	// If no static keys AND no role, there is no usable credential source.
	if cfg["aws_access_key_id"] == "" && cfg["role_arn"] == "" {
		return awssdk.Config{}, fmt.Errorf("baseConfig: role_arn or aws_access_key_id is required")
	}
	return RoleConfig(ctx, cfg)
}

// RoleConfig is the connector's AWS config without BaseConfig's demand for a
// stored credential: the base identity (static keys, else the process's own
// ambient identity, such as an ECS task role or IRSA), then role_arn assumed
// from it when set, presenting external_id. region is required. It is for
// connectors whose role is optional, such as a remote EKS Kubernetes
// connector; an AWS connector keeps BaseConfig.
func RoleConfig(ctx context.Context, cfg map[string]string) (awssdk.Config, error) {
	if cfg["region"] == "" {
		return awssdk.Config{}, fmt.Errorf("RoleConfig: region is required")
	}
	awsCfg, err := identityConfig(ctx, cfg)
	if err != nil {
		return awssdk.Config{}, err
	}

	// Layer role assumption on top of the base identity when requested.
	if roleARN := cfg["role_arn"]; roleARN != "" {
		stsClient := sts.NewFromConfig(awsCfg)
		awsCfg.Credentials = awssdk.NewCredentialsCache(
			stscreds.NewAssumeRoleProvider(stsClient, roleARN, func(o *stscreds.AssumeRoleOptions) {
				if ext := cfg["external_id"]; ext != "" {
					o.ExternalID = awssdk.String(ext)
				}
			}),
		)
	}

	return awsCfg, nil
}

// identityConfig is the connector's identity before any role is assumed:
// static keys if present, else the default chain (OIDC), and the hub hop when
// hub_role_arn is set.
func identityConfig(ctx context.Context, cfg map[string]string) (awssdk.Config, error) {
	opts := []func(*config.LoadOptions) error{
		config.WithRegion(cfg["region"]),
		config.WithHTTPClient(awsHTTPClient()),
		config.WithAPIOptions([]func(*middleware.Stack) error{capConnectRetries, withRateBudget(budgetAccount(cfg))}),
	}
	if keyID := cfg["aws_access_key_id"]; keyID != "" {
		secret := cfg["aws_secret_access_key"]
		if secret == "" {
			return awssdk.Config{}, fmt.Errorf("baseConfig: aws_secret_access_key required with aws_access_key_id")
		}
		opts = append(opts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(keyID, secret, cfg["aws_session_token"]),
		))
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return awssdk.Config{}, fmt.Errorf("baseConfig: load config: %w", err)
	}
	if hub := cfg[keyHubRoleARN]; hub != "" {
		awsCfg = withHubRole(awsCfg, hub)
	}
	return awsCfg, nil
}

// awsReadTimeout is how long an AWS call's connection may go silent before the
// attempt fails. The SDK sets no such bound for these services, so a region
// whose endpoint accepts a request and never answers held its call, its
// region's fan-out and the whole sweep until the collection deadline, leaving
// every scope after it unread. The window resets on every byte received, so a
// large page that is still arriving is unaffected; a timed-out attempt is
// retried within the SDK's bounded attempts (three by default), so one silent
// endpoint costs a call a few minutes at most, not the sweep. A var, not a
// const, so tests can lower it.
//
// It is well below the defaults the SDK plans to apply itself (opt-in today
// via AWS_ENABLE_DEFAULT_SOCKET_TIMEOUT_2026: 5 minutes in general, 15 for EC2,
// CloudWatch and other services with long-hold operations, none for EBS, S3,
// Lambda and other streaming-input services). Those ceilings serve callers
// that long-poll, wait or upload; the collector only lists and describes, and
// three attempts of 15 minutes would outlast the 20-minute collection budget.
// A minute is far above a describe call's normal first byte. Through a reused
// connection the first byte gets at least half the window (awsHTTPClient), so
// an answer slower than about 30 s there is retried, once more per attempt.
// The calls that can take that long to start answering get slowReadTimeout.
var awsReadTimeout = time.Minute

// slowReadTimeout is the window for the calls that compute before they answer,
// so their first byte can plausibly take more than half a minute: Cost
// Explorer's GetCostAndUsage and IAM's account-wide reads
// (GetAccountAuthorizationDetails, the credential report). It is the SDK's own
// planned general default.
const slowReadTimeout = 5 * time.Minute

// awsConnectTimeout bounds the TCP dial, the TLS handshake and, behind a
// proxy, the wait for its answer to CONNECT, of one attempt (the SDK's
// defaults are 30 s, 10 s and net/http's minute). An AWS endpoint that can be reached
// at all connects in well under a second; one that has not connected in 10 s
// sits behind a network path that drops the traffic, and the probe that finds
// it (probeRegion) should not wait three times longer to say so. A var, not a
// const, so tests can lower it.
var awsConnectTimeout = 10 * time.Second

// awsHTTPClient is the collector's HTTP client: awsConnectTimeout for the dial
// the TLS handshake and a proxy's CONNECT (boundProxyConnect), a typed error
// for a proxy that could not reach the endpoint (proxyConnectResponse),
// awsReadTimeout as the idle-read window, and
// pooled connections dropped after half of it.
//
// It stays a plain *awshttp.BuildableClient, not a type of our own: the SDK
// configures only that type further (AWS_CA_BUNDLE's root CAs, through
// WithTransportOptions), and refuses to load a config with any other.
func awsHTTPClient() *awshttp.BuildableClient {
	c := awshttp.NewBuildableClient().
		WithDialerOptions(func(d *net.Dialer) { d.Timeout = awsConnectTimeout }).
		WithTransportOptions(func(tr *http.Transport) {
			tr.TLSHandshakeTimeout = awsConnectTimeout
			tr.OnProxyConnectResponse = proxyConnectResponse
			// After the dialer options: a later WithDialerOptions would
			// replace DialContext and drop the bound.
			tr.DialContext = boundProxyConnect(tr.DialContext)
		})
	return withReadWindow(c, awsReadTimeout)
}

// withReadWindow is c with window as its idle-read timeout.
//
// The window is a read deadline on the connection, renewed by every read, and
// net/http's read loop starts its next read the moment a connection goes back
// to the pool. So a request sent on a connection that sat idle t seconds gets
// only window-t for its first byte, and one idle almost the whole window times
// out at once (retryably, but an attempt lost). Closing idle connections at
// window/2 means a reused connection always leaves a request at least half
// the window.
func withReadWindow(c *awshttp.BuildableClient, window time.Duration) *awshttp.BuildableClient {
	return c.WithReadTimeout(window).
		WithTransportOptions(func(tr *http.Transport) { tr.IdleConnTimeout = window / 2 })
}

// collectorBuilt reports whether c is the client awsHTTPClient built, as the
// SDK left it: the read timeout is a field only the collector sets to
// awsReadTimeout. The SDK's own default is a *BuildableClient too, without it.
func collectorBuilt(c awssdk.HTTPClient) (*awshttp.BuildableClient, bool) {
	b, ok := c.(*awshttp.BuildableClient)
	if !ok {
		return nil, false
	}
	d, set := b.GetReadTimeout()
	return b, set && d == awsReadTimeout
}

// withSlowReads is the collector's own HTTP client with slowReadTimeout in
// place of awsReadTimeout, every other setting (root CAs included) kept. Any
// other client (the SDK default, a protocol fixture's) is returned as is. The
// copy has a connection pool of its own, which the few slow calls can afford.
func withSlowReads(c awssdk.HTTPClient) awssdk.HTTPClient {
	if b, ours := collectorBuilt(c); ours {
		return withReadWindow(b, slowReadTimeout)
	}
	return c
}

// slowIAMReads is a per-call option giving one IAM call slowReadTimeout (see
// there). Only the account-wide reads take it (the authorization listings of
// iam_groups.go and iam_roles.go, whose pages carry policy documents, and the
// credential report): every other IAM call keeps the
// minute, so a silent IAM endpoint cannot hold global services for long.
func slowIAMReads(o *iam.Options) { o.HTTPClient = withSlowReads(o.HTTPClient) }

// keyHubRoleARN is the hub role an aws_org connector names when its hub trusts
// a principal (TrustType=principal) rather than handing graph a hub session
// directly; org children carry it in memory only, resolved from the org.
const keyHubRoleARN = "hub_role_arn"

// withHubRole returns base re-credentialed as the hub role: base's own
// credentials (ambient or a stored key) call sts:AssumeRole on hubRoleARN,
// cached and refreshed before expiry. Every Vulngraph role in the chain trusts
// only the hub role, so without this hop a principal-trust hub is refused.
func withHubRole(base awssdk.Config, hubRoleARN string) awssdk.Config {
	out := base.Copy()
	out.Credentials = awssdk.NewCredentialsCache(stscreds.NewAssumeRoleProvider(
		sts.NewFromConfig(base), hubRoleARN, func(o *stscreds.AssumeRoleOptions) {
			o.RoleSessionName = "graph-hub"
		}))
	return out
}
