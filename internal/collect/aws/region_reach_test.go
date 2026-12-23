package aws

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// sdkSendErr is err as the SDK returns a request that could not be sent:
// OperationError → RequestSendError → url.Error → err.
func sdkSendErr(err error) error {
	return &smithy.OperationError{
		ServiceID: "EC2", OperationName: "DescribeVpcs",
		Err: &smithyhttp.RequestSendError{Err: &url.Error{Op: "Post", URL: "https://ec2.me-south-1.amazonaws.com/", Err: err}},
	}
}

func dialErr(err error) error {
	return sdkSendErr(&net.OpError{Op: "dial", Net: "tcp", Err: err})
}

func TestConnectFailure(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"no error", nil, ""},
		{"an AWS API error reached the endpoint", &smithy.GenericAPIError{Code: "AccessDenied"}, ""},
		{"NXDOMAIN", sdkDNSErr("ec2.me-south-1.amazonaws.com", true), "DNS lookup failed"},
		{"a resolver timeout", sdkDNSErr("ec2.me-south-1.amazonaws.com", false), "DNS lookup failed"},
		{"connection refused", dialErr(os.NewSyscallError("connect", syscall.ECONNREFUSED)), "connection refused"},
		{"host unreachable", dialErr(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), "no route to host"},
		{"network unreachable", dialErr(os.NewSyscallError("connect", syscall.ENETUNREACH)), "no route to host"},
		{"dial timeout", dialErr(os.ErrDeadlineExceeded), "connection timed out"},
		{"another dial failure", dialErr(errors.New("socket: too many open files")), "connection failed"},
		{"TLS handshake timeout", sdkSendErr(errors.New("net/http: TLS handshake timeout")), "TLS handshake timed out"},
		{"a read timeout reached the endpoint", sdkSendErr(&net.OpError{Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded}), ""},
		{"a reset reached the endpoint", sdkSendErr(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}), ""},
		{"the SDK's response timeout reached the endpoint", &awshttp.ResponseTimeoutError{TimeoutDur: time.Minute}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, connectFailure(tt.err))
		})
	}
}

// probeEC2 answers the region probe with err.
type probeEC2 struct {
	*fakeEC2
	err error
}

func (p probeEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	return &ec2.DescribeRegionsOutput{}, p.err
}

func TestProbeRegion(t *testing.T) {
	refused := dialErr(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	require.Empty(t, probeRegion(t.Context(), probeEC2{fakeEC2: &fakeEC2{}}, "r1"), "an answer")
	require.Empty(t, probeRegion(t.Context(), probeEC2{fakeEC2: &fakeEC2{}, err: &smithy.GenericAPIError{Code: "UnauthorizedOperation"}}, "r1"), "a refusal is an answer")
	require.Equal(t, "connection refused", probeRegion(t.Context(), probeEC2{fakeEC2: &fakeEC2{}, err: refused}, "r1"))

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Empty(t, probeRegion(ctx, probeEC2{fakeEC2: &fakeEC2{}, err: refused}, "r1"), "no verdict once the caller's context has ended")
}

func TestUnreachableRegionsApply(t *testing.T) {
	var none collect.Result
	unreachableRegions{}.apply(&none)
	require.False(t, none.Partial)
	require.Empty(t, none.PartialReasons)

	var res collect.Result
	unreachableRegions{"me-south-1": "connection timed out", "me-central-1": "DNS lookup failed"}.apply(&res)
	require.True(t, res.Partial)
	require.Equal(t, []string{
		"2 regions unreachable from the collector's network, not read: me-central-1 (DNS lookup failed), me-south-1 (connection timed out); " +
			"check the collector's egress (firewall, proxy, routes, DNS), not the connector's permissions",
	}, res.PartialReasons)
}

// isolatedAWSConfig keeps the developer's own AWS config and environment out
// of a test that builds real SDK clients.
func isolatedAWSConfig(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(empty, nil, 0o600))
	t.Setenv("AWS_CONFIG_FILE", empty)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", empty)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "")
	t.Setenv("AWS_RETRY_MODE", "")
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_ENDPOINT_URL_EC2", "")
}

// lowConnectTimeout shortens awsConnectTimeout for one test.
func lowConnectTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := awsConnectTimeout
	awsConnectTimeout = d
	t.Cleanup(func() { awsConnectTimeout = prev })
}

// endpointEC2 is a real EC2 client of the collector's own config, sent to
// endpoint over httpClient.
func endpointEC2(t *testing.T, endpoint string, httpClient awssdk.HTTPClient) *ec2.Client {
	t.Helper()
	cfg, err := buildConfig(t.Context(), map[string]string{
		"region": "me-south-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	return ec2.NewFromConfig(cfg, func(o *ec2.Options) {
		o.BaseEndpoint = awssdk.String(endpoint)
		if httpClient != nil {
			o.HTTPClient = httpClient
		}
	})
}

// closedPort is a local address nothing listens on: a dial there is refused.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

// neverAccepting is a listener the test never accepts on: the kernel completes
// the TCP handshake, and the TLS handshake then hears nothing back.
func neverAccepting(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

// countingDials is the collector's HTTP client counting its dials; blackhole
// makes every dial wait out its timeout, as one to a host that drops the SYN.
func countingDials(dials *atomic.Int32, blackhole bool) *awshttp.BuildableClient {
	return awsHTTPClient().WithDialerOptions(func(d *net.Dialer) {
		d.ControlContext = func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
			dials.Add(1)
			if blackhole {
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		}
	})
}

func TestAWSHTTPClient_ConnectTimeouts(t *testing.T) {
	isolatedAWSConfig(t)
	lowConnectTimeout(t, 3*time.Second) // neither SDK default, so a client left with one shows
	cfg, err := buildConfig(t.Context(), map[string]string{
		"region": "eu-west-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret",
	})
	require.NoError(t, err)
	b, ok := cfg.HTTPClient.(*awshttp.BuildableClient)
	require.True(t, ok, "%T", cfg.HTTPClient)
	require.Equal(t, awsConnectTimeout, b.GetDialer().Timeout)
	require.Equal(t, awsConnectTimeout, b.GetTransport().TLSHandshakeTimeout)
	slow, ok := withSlowReads(b).(*awshttp.BuildableClient)
	require.True(t, ok)
	require.Equal(t, awsConnectTimeout, slow.GetDialer().Timeout, "the slow-read copy keeps the connect timeout")
}

// A call whose attempts cannot connect stops after maxConnectAttempts; one
// whose attempts reach the endpoint keeps the retryer's own three.
func TestCapConnectRetries(t *testing.T) {
	isolatedAWSConfig(t)
	lowConnectTimeout(t, 200*time.Millisecond)

	for _, tt := range []struct {
		name      string
		blackhole bool
		class     string
	}{
		{"refused", false, "connection refused"},
		{"dial timeout", true, "connection timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var dials atomic.Int32
			client := endpointEC2(t, "https://"+closedPort(t), countingDials(&dials, tt.blackhole))
			_, err := client.DescribeRegions(t.Context(), &ec2.DescribeRegionsInput{})
			require.Equal(t, tt.class, connectFailure(err), "%v", err)
			require.Equal(t, int32(maxConnectAttempts), dials.Load())
		})
	}

	t.Run("an endpoint that answers 503 keeps the retryer's attempts", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv.Close)
		_, err := endpointEC2(t, srv.URL, nil).DescribeRegions(t.Context(), &ec2.DescribeRegionsInput{})
		require.Error(t, err)
		require.Equal(t, int32(3), calls.Load())
	})
}

// A region whose EC2 endpoint refuses, drops or never answers the connection
// is skipped after the probe, within a few connect timeouts: none of its
// calls run, it is named unread and not read, nothing in it is complete, and
// the note says it is the collector's network. The reachable region beside it
// is read as ever.
func TestCollect_UnreachableRegionIsSkippedFast(t *testing.T) {
	isolatedAWSConfig(t)
	const connect = 200 * time.Millisecond
	lowConnectTimeout(t, connect)

	for _, tt := range []struct {
		name      string
		addr      func(*testing.T) string
		blackhole bool
		class     string
	}{
		{"refused", closedPort, false, "connection refused"},
		{"blackholed", closedPort, true, "connection timed out"},
		{"never accepts", neverAccepting, false, "TLS handshake timed out"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var dials atomic.Int32
			unreachable := endpointEC2(t, "https://"+tt.addr(t), countingDials(&dials, tt.blackhole))
			c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
				if cfg["region"] == "me-south-1" {
					return unreachable, "me-south-1", nil
				}
				return fakeRegion(), cfg["region"], nil
			}}

			started := time.Now()
			res, err := c.Collect(t.Context(), map[string]string{"regions": "me-south-1,eu-west-1"})
			took := time.Since(started)

			require.NoError(t, err)
			t.Logf("unreachable region skipped after %s (whole sweep %s, connect timeout %s)", res.ScopeDurations["me-south-1"], took, connect)
			require.Less(t, res.ScopeDurations["me-south-1"], 2*maxConnectAttempts*connect+3*time.Second, "two connect timeouts and one backoff, not every call's retries")
			require.Equal(t, int32(maxConnectAttempts), dials.Load(), "the probe alone dialled, and only twice")
			require.True(t, res.Partial)
			require.Equal(t, []string{"me-south-1"}, res.UnreadScopes)
			require.Equal(t, []string{"eu-west-1"}, res.ReadScopes, "an unreachable region is never stamped read")
			for _, e := range res.CompletedEnumerations {
				require.False(t, strings.HasPrefix(e.Scope, "me-south-1/"), "nothing in an unreachable region is complete: %s", e.Scope)
			}
			require.Contains(t, completedScopes(res), "eu-west-1/ec2:security-groups")
			require.Equal(t, []string{
				"1 region unreachable from the collector's network, not read: me-south-1 (" + tt.class + "); " +
					"check the collector's egress (firewall, proxy, routes, DNS), not the connector's permissions",
			}, res.PartialReasons)
			require.NotContains(t, strings.Join(res.PartialReasons, " "), "127.0.0.1", "no address in the note")
		})
	}
}

// An unreachable region does not lead the sweep: the first region that runs
// does, so a region too big for the budget behind an always-unreachable one is
// still stamped read when the deadline cuts it, and waits its turn.
func TestCollect_UnreachableRegionDoesNotLead(t *testing.T) {
	ctx := newExpiringCtx(t.Context())
	refused := dialErr(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "down" {
			return probeEC2{fakeEC2: fakeRegion(), err: refused}, "down", nil
		}
		return cuttingEC2{fakeEC2: fakeRegion(), cancel: ctx.expire}, cfg["region"], nil
	}}

	res, err := c.Collect(ctx, map[string]string{"region": "base", "regions": "down,big,other"})

	require.NoError(t, err)
	require.Equal(t, []string{"down", "big", "other"}, res.UnreadScopes)
	require.Equal(t, []string{"big"}, res.ReadScopes, "big led the sweep once down was skipped")
}

// The GuardDuty listing of an unreachable region is unread, and the account's
// listing-unread finding says why.
func TestCollect_UnreachableRegionKeepsGuardDutyUnread(t *testing.T) {
	refused := dialErr(os.NewSyscallError("connect", syscall.ECONNREFUSED))
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "down" {
			return probeEC2{fakeEC2: fakeRegion(), err: refused}, "down", nil
		}
		return fakeRegion(), cfg["region"], nil
	}}

	res, err := c.Collect(t.Context(), map[string]string{"region": "base", "regions": "down,up", "aws_account_id": "111122223333"})

	require.NoError(t, err)
	var found bool
	for _, f := range res.Findings {
		if f.CheckID == guardDutyListingUnreadCheckID {
			found = true
			require.Equal(t, "down", f.Metadata["guardduty_unread_regions"])
			require.Contains(t, f.Description, "down: "+unreachableReason("connection refused"))
		}
	}
	require.True(t, found, "the listing-unread finding is raised for the unreachable region")
	require.Empty(t, res.ClosedFindings)
}
