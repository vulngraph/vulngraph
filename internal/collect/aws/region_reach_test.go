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
	"sync"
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

func proxyErr(err error) error {
	return sdkSendErr(&net.OpError{Op: "proxyconnect", Net: "tcp", Err: err})
}

var refusedErr = dialErr(os.NewSyscallError("connect", syscall.ECONNREFUSED))

func TestConnectFailure(t *testing.T) {
	sts := &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"no error", nil, ""},
		{"an AWS API error reached the endpoint", &smithy.GenericAPIError{Code: "AccessDenied"}, ""},
		{"NXDOMAIN", sdkDNSErr("ec2.me-south-1.amazonaws.com", true), "DNS lookup failed"},
		{"a resolver timeout", sdkDNSErr("ec2.me-south-1.amazonaws.com", false), "DNS lookup failed"},
		{"connection refused", refusedErr, "connection refused"},
		{"host unreachable", dialErr(os.NewSyscallError("connect", syscall.EHOSTUNREACH)), "no route to host"},
		{"network unreachable", dialErr(os.NewSyscallError("connect", syscall.ENETUNREACH)), "no route to host"},
		{"the kernel's connect timeout", dialErr(os.NewSyscallError("connect", syscall.ETIMEDOUT)), "connection timed out"},
		{"dial timeout", dialErr(os.ErrDeadlineExceeded), "connection timed out"},
		{"out of file descriptors is a local fault", dialErr(os.NewSyscallError("socket", syscall.EMFILE)), ""},
		{"a cancelled dial is a local fault", dialErr(errors.New("operation was canceled")), ""},
		{"TLS handshake timeout", sdkSendErr(errors.New("net/http: TLS handshake timeout")), "TLS handshake timed out"},
		{"the proxy refuses the connection", proxyErr(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}), "proxy unreachable: connection refused"},
		{"the proxy's name does not resolve", proxyErr(&net.DNSError{Err: "no such host", Name: "proxy.internal", IsNotFound: true}), "proxy unreachable: DNS lookup failed"},
		{"a local fault dialling the proxy", proxyErr(&net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("socket", syscall.EMFILE)}), ""},
		{"the proxy cannot reach the endpoint", sdkSendErr(proxyConnectRefused{status: "502 Bad Gateway"}), "the proxy could not reach the endpoint (502 Bad Gateway)"},
		{"STS could not be reached", sdkSendErr(sts), "connection refused"},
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

func TestProxyConnectResponse(t *testing.T) {
	for code, typed := range map[int]bool{http.StatusBadGateway: true, http.StatusServiceUnavailable: true, http.StatusGatewayTimeout: true, http.StatusProxyAuthRequired: false, http.StatusOK: false} {
		err := proxyConnectResponse(t.Context(), nil, nil, &http.Response{StatusCode: code, Status: http.StatusText(code)})
		require.Equal(t, typed, err != nil, "%d", code)
	}
}

// probeEC2 answers the region probe with err; expire, when set, ends the
// sweep's deadline during the probe.
type probeEC2 struct {
	*fakeEC2
	err    error
	expire func()
}

func (p probeEC2) DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	if p.expire != nil {
		p.expire()
	}
	return &ec2.DescribeRegionsOutput{}, p.err
}

func TestProbeRegion(t *testing.T) {
	stsRefused := sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole",
		Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}})
	tests := []struct {
		name string
		err  error
		want probeResult
	}{
		{"an answer", nil, probeResult{}},
		{"a refusal is an answer", &smithy.GenericAPIError{Code: "UnauthorizedOperation"}, probeResult{}},
		{"EC2 unreachable", refusedErr, probeResult{class: "connection refused"}},
		{"STS unreachable is no verdict on the region", stsRefused, probeResult{class: "connection refused", credentials: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, probeRegion(t.Context(), probeEC2{fakeEC2: &fakeEC2{}, err: tt.err}, "r1"))
		})
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Equal(t, probeResult{cut: true}, probeRegion(ctx, probeEC2{fakeEC2: &fakeEC2{}, err: refusedErr}, "r1"), "no verdict once the caller's context has ended")
}

// heldEC2 holds the probe until its context ends, or held passes: a proxy
// that never answers CONNECT.
type heldEC2 struct {
	*fakeEC2
	held time.Duration
}

func (h heldEC2) DescribeRegions(ctx context.Context, _ *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(h.held):
		return nil, errors.New("held")
	}
}

// The probe has its own bound: a call held without an answer is no answer.
func TestProbeRegion_BoundedByItsOwnTimeout(t *testing.T) {
	lowConnectTimeout(t, 10*time.Millisecond)
	started := time.Now()
	got := probeRegion(t.Context(), heldEC2{fakeEC2: &fakeEC2{}, held: 30 * time.Second}, "r1")
	require.Equal(t, probeResult{class: "no answer within " + probeTimeout().String()}, got)
	require.Less(t, time.Since(started), probeTimeout()+time.Second)
}

func TestFromSTS(t *testing.T) {
	require.False(t, fromSTS(refusedErr))
	require.False(t, fromSTS(sdkSendErr(errors.New("failed to refresh cached credentials"))), "a credential error with no STS call in it")
	require.True(t, fromSTS(sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRoleWithWebIdentity", Err: errors.New("x")})))
}

func TestUnreachableRegionsApply(t *testing.T) {
	var none collect.Result
	unreachableRegions{}.apply(&none)
	require.False(t, none.Partial)
	require.Empty(t, none.PartialReasons)

	u := unreachableRegions{}
	u.add("me-south-1", "connection timed out", 3, []regionFailure{{err: refusedErr}, {err: refusedErr}, {err: &smithy.GenericAPIError{Code: "AccessDenied"}}})
	u.add("me-central-1", "DNS lookup failed", 0, nil)
	var res collect.Result
	u.apply(&res)
	require.True(t, res.Partial)
	require.Equal(t, []string{
		"2 regions not fully read, the EC2 endpoint unreachable from the collector's network: me-central-1 (DNS lookup failed), " +
			"me-south-1 (connection timed out; 2 of its 3 other service reads could not connect either); " + egressAdvice,
	}, res.PartialReasons)
}

func TestCredentialsUnreachable(t *testing.T) {
	var res collect.Result
	credentialsUnreachable(&res, "connection timed out", 4)
	require.True(t, res.Partial)
	require.Equal(t, []string{"STS endpoint unreachable from the collector's network (connection timed out): credentials could not be obtained, " +
		"so the sweep stopped with 4 scopes not read; " + egressAdvice}, res.PartialReasons)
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
	t.Setenv("AWS_ENDPOINT_URL_STS", "")
}

// lowConnectTimeout shortens awsConnectTimeout for one test.
func lowConnectTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := awsConnectTimeout
	awsConnectTimeout = d
	t.Cleanup(func() { awsConnectTimeout = prev })
}

var staticKeys = map[string]string{"region": "me-south-1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret"}

// endpointEC2 is a real EC2 client of the collector's own config (cfg), sent
// to endpoint over httpClient (the config's own when nil).
func endpointEC2(t *testing.T, cfg map[string]string, endpoint string, httpClient awssdk.HTTPClient) *ec2.Client {
	t.Helper()
	awsCfg, err := buildConfig(t.Context(), cfg)
	require.NoError(t, err)
	return ec2.NewFromConfig(awsCfg, func(o *ec2.Options) {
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

// holdingProxy accepts connections and never answers them: a proxy that holds
// a CONNECT open.
func holdingProxy(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	return l.Addr().String()
}

// badGatewayProxy answers every CONNECT 502, as a proxy that cannot reach the
// endpoint does.
func badGatewayProxy(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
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

// viaProxy is the collector's HTTP client sending everything through the
// proxy at addr.
func viaProxy(addr string) *awshttp.BuildableClient {
	return awsHTTPClient().WithTransportOptions(func(tr *http.Transport) {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: addr})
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
	require.NotNil(t, b.GetTransport().OnProxyConnectResponse, "a proxy's 502 to CONNECT is typed")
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
			client := endpointEC2(t, staticKeys, "https://"+closedPort(t), countingDials(&dials, tt.blackhole))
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
		_, err := endpointEC2(t, staticKeys, srv.URL, nil).DescribeRegions(t.Context(), &ec2.DescribeRegionsInput{})
		require.Error(t, err)
		require.Equal(t, int32(3), calls.Load())
	})
}

// A region whose EC2 endpoint refuses, drops or never answers the connection,
// directly or through a proxy that is down, cannot reach it, or holds the
// CONNECT, has its EC2 reads skipped after the probe, within a bounded time:
// none of its EC2 calls run, it is not stamped read, nothing in it is
// complete, and the note says it is the collector's network. It is not named
// among the deadline's unread scopes. The reachable region beside it is read
// as ever. No AWS endpoint is contacted: every address is local.
func TestCollect_UnreachableRegionIsSkippedFast(t *testing.T) {
	isolatedAWSConfig(t)
	const connect = 200 * time.Millisecond
	lowConnectTimeout(t, connect)
	const awsHost = "https://ec2.me-south-1.amazonaws.com"

	for _, tt := range []struct {
		name   string
		client func(t *testing.T, dials *atomic.Int32) *ec2.Client
		dials  int32 // -1: not counted
		class  string
	}{
		{"refused", func(t *testing.T, d *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, "https://"+closedPort(t), countingDials(d, false))
		}, maxConnectAttempts, "connection refused"},
		{"blackholed", func(t *testing.T, d *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, "https://"+closedPort(t), countingDials(d, true))
		}, maxConnectAttempts, "connection timed out"},
		{"never accepts", func(t *testing.T, d *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, "https://"+neverAccepting(t), countingDials(d, false))
		}, maxConnectAttempts, "TLS handshake timed out"},
		{"proxy down", func(t *testing.T, _ *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, awsHost, viaProxy(closedPort(t)))
		}, -1, "proxy unreachable: connection refused"},
		{"proxy answers 502", func(t *testing.T, _ *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, awsHost, viaProxy(badGatewayProxy(t)))
		}, -1, "the proxy could not reach the endpoint (502 Bad Gateway)"},
		{"proxy holds the CONNECT", func(t *testing.T, _ *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, awsHost, viaProxy(holdingProxy(t)))
		}, -1, "no answer within " + probeTimeout().String()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var dials atomic.Int32
			unreachable := tt.client(t, &dials)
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
			t.Logf("EC2-unreachable region skipped after %s (whole sweep %s, connect timeout %s)", res.ScopeDurations["me-south-1"], took, connect)
			require.Less(t, res.ScopeDurations["me-south-1"], probeTimeout()+time.Second, "the probe's bound, not every call's retries")
			if tt.dials >= 0 {
				require.Equal(t, tt.dials, dials.Load(), "the probe alone dialled, and only twice")
			}
			require.True(t, res.Partial)
			require.Empty(t, res.UnreadScopes, "not the deadline's: the note names it apart")
			require.Equal(t, []string{"eu-west-1"}, res.ReadScopes, "an EC2-unreachable region is never stamped read")
			for _, e := range res.CompletedEnumerations {
				require.False(t, strings.HasPrefix(e.Scope, "me-south-1/"), "nothing in an unreachable region is complete: %s", e.Scope)
			}
			require.Contains(t, completedScopes(res), "eu-west-1/ec2:security-groups")
			require.Equal(t, []string{
				"1 region not fully read, the EC2 endpoint unreachable from the collector's network: me-south-1 (" + tt.class + "); " + egressAdvice,
			}, res.PartialReasons)
			require.NotContains(t, strings.Join(res.PartialReasons, " "), "127.0.0.1", "no address in the note")
		})
	}
}

// With EC2 unreachable the region's other services still run: egress filtered
// by hostname can leave them reachable. Here they cannot connect either, and
// the note counts them; GuardDuty's listing is unread for the network, and
// its finding says to fix the egress, not to grant permissions.
func TestCollect_EC2UnreachableRegionStillReadsItsOtherServices(t *testing.T) {
	noNetworkCfg(t)
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "me-south-1" {
			return probeEC2{fakeEC2: fakeRegion(), err: refusedErr}, "me-south-1", nil
		}
		return fakeRegion(), cfg["region"], nil
	}}

	res, err := c.Collect(t.Context(), map[string]string{"role_arn": "arn:aws:iam::111122223333:role/graph", "regions": "me-south-1"})

	require.NoError(t, err)
	require.NotContains(t, res.ReadScopes, "me-south-1")
	require.Empty(t, res.UnreadScopes)
	var note string
	for _, r := range res.PartialReasons {
		if strings.Contains(r, "EC2 endpoint unreachable") {
			note = r
		}
	}
	require.Contains(t, note, "me-south-1 (connection refused; ")
	require.Contains(t, note, "other service reads could not connect either")
	for _, e := range res.CompletedEnumerations {
		require.False(t, strings.HasPrefix(e.Scope, "me-south-1/ec2:"), "no EC2 listing ran: %s", e.Scope)
	}
	var gd *string
	for _, f := range res.Findings {
		if f.CheckID == guardDutyListingUnreadCheckID {
			gd = &f.Remediation
			require.Contains(t, f.Description, "me-south-1: endpoint unreachable from the collector's network")
		}
	}
	require.NotNil(t, gd, "the GuardDuty listing that could not connect is unread")
	require.Contains(t, *gd, "Let the collector's network reach GuardDuty in me-south-1")
	require.NotContains(t, *gd, "Grant the connector's role")
}

// STS that cannot be reached for credentials is no region's fault: the sweep
// stops once, every scope from there on is unread, and the note says so once.
func TestCollect_STSUnreachableStopsTheSweepOnce(t *testing.T) {
	isolatedAWSConfig(t)
	lowConnectTimeout(t, 200*time.Millisecond)
	t.Setenv("AWS_ENDPOINT_URL_STS", "http://"+closedPort(t))
	ec2Srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(ec2Srv.Close)
	cfg := map[string]string{"region": "r1", "aws_access_key_id": "AKIA", "aws_secret_access_key": "secret", "role_arn": "arn:aws:iam::111122223333:role/graph"}
	client := endpointEC2(t, cfg, ec2Srv.URL, nil)
	c := &Collector{newClient: func(context.Context, map[string]string) (ec2API, string, error) { return client, "r1", nil }}

	res, err := c.Collect(t.Context(), map[string]string{"region": "r1", "regions": "r1,r2", "aws_account_id": "111122223333"})

	require.NoError(t, err)
	require.True(t, res.Partial)
	require.Equal(t, []string{"r1", "r2"}, res.UnreadScopes)
	require.Empty(t, res.ReadScopes)
	require.Len(t, res.PartialReasons, 1, "%v", res.PartialReasons)
	require.Contains(t, res.PartialReasons[0], "STS endpoint unreachable from the collector's network (connection refused)")
	require.NotContains(t, res.PartialReasons[0], "EC2 endpoint")
}

// A probe the deadline cut ends the sweep there: the region does not fan out
// on a dead context, and is not stamped read for leading.
func TestCollect_ProbeCutByTheDeadline(t *testing.T) {
	ctx := newExpiringCtx(t.Context())
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "r1" {
			return probeEC2{fakeEC2: fakeRegion(), expire: ctx.expire}, "r1", nil
		}
		return fakeRegion(), cfg["region"], nil
	}}

	res, err := c.Collect(ctx, map[string]string{"region": "base", "regions": "r1,r2"})

	require.NoError(t, err)
	require.Equal(t, []string{"r1", "r2"}, res.UnreadScopes)
	require.Empty(t, res.ReadScopes, "a region whose probe was cut is not stamped read")
	for _, a := range res.Assets {
		require.NotEqual(t, "r1", a.Region, "r1 did not fan out on the dead context")
	}
}

// A region whose EC2 endpoint is down does not lead the sweep: the first
// region that runs does, so a region too big for the budget behind an
// always-unreachable one is still stamped read when the deadline cuts it, and
// waits its turn.
func TestCollect_UnreachableRegionDoesNotLead(t *testing.T) {
	ctx := newExpiringCtx(t.Context())
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "down" {
			return probeEC2{fakeEC2: fakeRegion(), err: refusedErr}, "down", nil
		}
		return cuttingEC2{fakeEC2: fakeRegion(), cancel: ctx.expire}, cfg["region"], nil
	}}

	res, err := c.Collect(ctx, map[string]string{"region": "base", "regions": "down,big,other"})

	require.NoError(t, err)
	require.Equal(t, []string{"big", "other"}, res.UnreadScopes)
	require.Equal(t, []string{"big"}, res.ReadScopes, "big led the sweep once down was skipped")
}
