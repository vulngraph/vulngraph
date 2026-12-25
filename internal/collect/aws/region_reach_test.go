package aws

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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

	"github.com/vulngraph/vulngraph/internal/app/finding"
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
		{"the proxy holds the CONNECT", sdkSendErr(proxyConnectTimeout{after: 10 * time.Second}), "the proxy did not answer CONNECT within 10s"},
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
	answer := func(err error) func(context.Context) error { return func(context.Context) error { return err } }
	denied := &smithy.GenericAPIError{Code: "UnauthorizedOperation"}
	tests := []struct {
		name   string
		ec2Err error
		other  func(context.Context) error
		want   regionProbe
	}{
		{"an answer", nil, nil, regionProbe{}},
		{"a refusal is an answer", denied, answer(denied), regionProbe{}},
		{"EC2 unreachable, no second probe", refusedErr, nil, regionProbe{ec2: "connection refused"}},
		{"EC2 unreachable, Lambda answers", refusedErr, answer(nil), regionProbe{ec2: "connection refused"}},
		{"Lambda unreachable, EC2 answers", nil, answer(refusedErr), regionProbe{other: "connection refused"}},
		{"both unreachable", refusedErr, answer(dialErr(os.ErrDeadlineExceeded)), regionProbe{ec2: "connection refused", other: "connection timed out"}},
		{"STS unreachable is no verdict on the region", stsRefused, answer(nil), regionProbe{credentials: credentialsFault(stsSource, "connection refused")}},
		{"STS unreachable from the second probe", nil, answer(stsRefused), regionProbe{credentials: credentialsFault(stsSource, "connection refused")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, probeRegion(t.Context(), probeEC2{fakeEC2: &fakeEC2{}, err: tt.ec2Err}, tt.other, "r1"))
		})
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.Equal(t, regionProbe{cut: true}, probeRegion(ctx, probeEC2{fakeEC2: &fakeEC2{}, err: refusedErr}, answer(refusedErr), "r1"), "no verdict once the caller's context has ended")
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
	got := probeRegion(t.Context(), heldEC2{fakeEC2: &fakeEC2{}, held: 30 * time.Second}, nil, "r1")
	require.Equal(t, regionProbe{ec2: "no answer within " + probeTimeout().String()}, got)
	require.Less(t, time.Since(started), probeTimeout()+time.Second)
}

func TestCredentialsSource(t *testing.T) {
	sts := func(err error) error {
		return sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRoleWithWebIdentity", Err: err})
	}
	imds := &smithy.OperationError{ServiceID: "ec2imds", OperationName: "GetMetadata", Err: errors.New("x")}
	ecs := &smithy.OperationError{ServiceID: "endpoint-credentials", OperationName: "GetCredentials", Err: errors.New("x")}
	require.Empty(t, credentialsSource(refusedErr))
	require.Empty(t, credentialsSource(sdkSendErr(errors.New("failed to refresh cached credentials"))), "a credential error with no credential endpoint in it")
	require.Equal(t, stsSource, credentialsSource(sts(errors.New("x"))))
	require.Equal(t, baseSource, credentialsSource(sts(imds)), "the instance role under the AssumeRole is to blame")
	require.Equal(t, baseSource, credentialsSource(sts(ecs)), "so is the task role")
	require.Equal(t, "the base credentials (instance or task role) could not be fetched (connection timed out)", credentialsFault(baseSource, "connection timed out"))
	require.Equal(t, "STS endpoint unreachable from the collector's network (connection timed out)", credentialsFault(stsSource, "connection timed out"))
}

// The account check failing on a credential endpoint the network kept silent
// says so; any other failure is left as it is.
func TestWithCredentialsFault(t *testing.T) {
	silent := sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "GetCallerIdentity", Err: &awshttp.ResponseTimeoutError{TimeoutDur: time.Minute}})
	require.ErrorContains(t, withCredentialsFault(silent), "STS endpoint unreachable from the collector's network (no answer): ")
	require.ErrorIs(t, withCredentialsFault(silent), silent)
	denied := sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "GetCallerIdentity", Err: &smithy.GenericAPIError{Code: "AccessDenied"}})
	require.Equal(t, denied, withCredentialsFault(denied))
	require.Equal(t, refusedErr, withCredentialsFault(refusedErr))
}

// The credential bound outlasts one attempt's read window and its retry, so a
// fetch that waits a read window out and then succeeds is a working account.
func TestCredentialBoundOutlastsAReadWindowAndARetry(t *testing.T) {
	require.Greater(t, credentialBound, 2*awsReadTimeout)
}

// An account check that STS left unanswered fails naming STS.
func TestCollect_AccountCheckOnASilentSTSNamesSTS(t *testing.T) {
	silent := &smithy.OperationError{ServiceID: "STS", OperationName: "GetCallerIdentity", Err: &awshttp.ResponseTimeoutError{TimeoutDur: time.Minute}}
	c := withSTS(&Collector{newClient: regionClient("r1", fakeRegion())}, &fakeSTS{err: silent})
	_, err := c.Collect(t.Context(), map[string]string{"region": "r1", "regions": "r1"})
	require.ErrorContains(t, err, "STS endpoint unreachable from the collector's network (no answer)")
}

// lowCredentialBound shortens credentialBound for one test.
func lowCredentialBound(t *testing.T, d time.Duration) {
	t.Helper()
	prev := credentialBound
	credentialBound = d
	t.Cleanup(func() { credentialBound = prev })
}

// fetches answers one fetch per call from errs, nil once they run out.
func fetches(errs ...error) func(context.Context) error {
	return func(context.Context) error {
		if len(errs) == 0 {
			return nil
		}
		err := errs[0]
		errs = errs[1:]
		return err
	}
}

// A credentials fault is the bound passing without an answer, or a failure to
// connect that the next fetch repeats; a lone blip of either kind, a refusal,
// or an attempt that gave up waiting is not.
func TestSettleWith(t *testing.T) {
	stsDNS := sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: sdkDNSErr("sts.me-south-1.amazonaws.com", false)})
	stsRefused := sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: refusedErr})
	stsTimeout := sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: &awshttp.ResponseTimeoutError{TimeoutDur: time.Minute}})
	tests := []struct {
		name  string
		fetch func(context.Context) error
		fault string
	}{
		{"credentials in hand", fetches(), ""},
		{"one DNS error, then the credentials", fetches(stsDNS), ""},
		{"one refused dial, then the credentials", fetches(stsRefused), ""},
		{"an attempt that waited out its read window, then the credentials", fetches(stsTimeout, stsTimeout), ""},
		{"refused twice", fetches(stsRefused, stsRefused), credentialsFault(stsSource, "connection refused")},
		{"DNS fails twice", fetches(stsDNS, stsDNS), credentialsFault(stsSource, "DNS lookup failed")},
		{"STS refuses the role", fetches(&smithy.GenericAPIError{Code: "AccessDenied"}), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fault, cut := settleWith(t.Context(), tt.fetch)
			require.Equal(t, tt.fault, fault)
			require.False(t, cut)
		})
	}

	t.Run("no answer within the bound", func(t *testing.T) {
		lowCredentialBound(t, 50*time.Millisecond)
		held := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		fault, cut := settleWith(t.Context(), held)
		require.Equal(t, credentialsFault(stsSource, "no answer within 50ms"), fault)
		require.False(t, cut)
	})
}

func TestUnreachableRegionsApply(t *testing.T) {
	var none collect.Result
	unreachableRegions{}.apply(t.Context(), &none)
	require.False(t, none.Partial)
	require.Empty(t, none.PartialReasons)

	failures := []regionFailure{{err: refusedErr}, {err: refusedErr}, {err: &smithy.GenericAPIError{Code: "AccessDenied"}}}
	u := unreachableRegions{
		"me-south-1":   {ec2: "connection timed out", others: 3, failed: connectFailures(failures)},
		"me-central-1": {ec2: "DNS lookup failed"},
		"il-central-1": {ec2: "connection timed out", other: "connection timed out"},
	}
	var res collect.Result
	u.apply(t.Context(), &res)
	require.True(t, res.Partial)
	require.Equal(t, []string{
		"3 regions not fully read, unreachable from the collector's network: " +
			"il-central-1 (EC2 endpoint: connection timed out; Lambda endpoint: connection timed out; nothing in it read), " +
			"me-central-1 (EC2 endpoint: DNS lookup failed), " +
			"me-south-1 (EC2 endpoint: connection timed out; 2 of its 3 other service reads could not connect either); " + egressAdvice,
	}, res.PartialReasons)
}

func TestCredentialsUnreachable(t *testing.T) {
	var res collect.Result
	credentialsUnreachable(&res, credentialsFault(stsSource, "connection timed out"), 4)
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

// holdingProxy accepts connections, counting them in accepted, and never
// answers them: a proxy that holds a CONNECT open.
func holdingProxy(t *testing.T, accepted *atomic.Int32) string {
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
			accepted.Add(1)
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

	// Every collector call goes through this client, so a proxy holding
	// CONNECT costs any of them two connect timeouts, not three of net/http's
	// minutes. Two connections accepted pins that the retryer retries a
	// proxyConnectTimeout (it has Timeout, no Temporary) exactly once.
	t.Run("a proxy that holds the CONNECT", func(t *testing.T) {
		var accepted atomic.Int32
		client := endpointEC2(t, staticKeys, "https://ec2.me-south-1.amazonaws.com", viaProxy(holdingProxy(t, &accepted)))
		started := time.Now()
		_, err := client.DescribeRegions(t.Context(), &ec2.DescribeRegionsInput{})
		took := time.Since(started)
		require.Equal(t, "the proxy did not answer CONNECT within 200ms", connectFailure(err), "%v", err)
		require.Equal(t, int32(maxConnectAttempts), accepted.Load())
		t.Logf("held CONNECT gave up after %s", took)
		require.Less(t, took, maxConnectAttempts*awsConnectTimeout+3*time.Second)
	})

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
		{"proxy holds the CONNECT", func(t *testing.T, d *atomic.Int32) *ec2.Client {
			return endpointEC2(t, staticKeys, awsHost, viaProxy(holdingProxy(t, d)))
		}, maxConnectAttempts, "the proxy did not answer CONNECT within 200ms"},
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
			res, err := c.Collect(t.Context(), map[string]string{"regions": "me-south-1,eu-west-1", "aws_account_id": testAccount})
			took := time.Since(started)

			require.NoError(t, err)
			t.Logf("EC2-unreachable region skipped after %s (whole sweep %s, connect timeout %s)", res.ScopeDurations["me-south-1"], took, connect)
			require.Less(t, res.ScopeDurations["me-south-1"], probeTimeout()+time.Second, "the probe's bound, not every call's retries")
			if tt.dials >= 0 {
				require.Equal(t, tt.dials, dials.Load(), "the probe alone dialled, and only twice")
			}
			require.True(t, res.Partial)
			require.Equal(t, []string{"me-south-1"}, res.UnreadScopes, "unread, for every reader of the unread scopes")
			require.Equal(t, []string{"me-south-1"}, res.UnreachableScopes, "and named unreachable, so the budget note leaves it out")
			require.Equal(t, []string{"eu-west-1"}, res.ReadScopes, "an EC2-unreachable region is never stamped read")
			for _, e := range res.CompletedEnumerations {
				require.False(t, strings.HasPrefix(e.Scope, "me-south-1/"), "nothing in an unreachable region is complete: %s", e.Scope)
			}
			require.Contains(t, completedScopes(res), "eu-west-1/ec2:security-groups")
			require.Equal(t, []string{
				"1 region not fully read, unreachable from the collector's network: me-south-1 (EC2 endpoint: " + tt.class + "); " + egressAdvice,
			}, res.PartialReasons)
			require.NotContains(t, strings.Join(res.PartialReasons, " "), "127.0.0.1", "no address in the note")
		})
	}
}

// ec2APIVersion is in the body of every EC2 query-protocol request.
const ec2APIVersion = "Version=2016-11-15"

// answeringEndpoint answers every request 400 and records the EC2 requests
// among them, by action.
func answeringEndpoint(t *testing.T) (endpoint string, ec2Actions func() []string) {
	t.Helper()
	var mu sync.Mutex
	var actions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), ec2APIVersion) {
			v, _ := url.ParseQuery(string(body))
			mu.Lock()
			actions = append(actions, v.Get("Action"))
			mu.Unlock()
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(actions)
	}
}

// With only EC2 unreachable, every task on the EC2 endpoint is skipped, the
// catalogue's ec2Host services included, and the rest run: egress filtered by
// hostname can leave them reachable.
func TestCollect_EC2UnreachableRegionSkipsEveryEC2Task(t *testing.T) {
	noNetworkCfg(t)
	endpoint, ec2Actions := answeringEndpoint(t)
	t.Setenv("AWS_ENDPOINT_URL", endpoint)
	// GuardDuty alone cannot connect either, so its listing is unread for the
	// network.
	t.Setenv("AWS_ENDPOINT_URL_GUARDDUTY", "http://"+closedPort(t))
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "me-south-1" {
			return probeEC2{fakeEC2: fakeRegion(), err: refusedErr}, "me-south-1", nil
		}
		return fakeRegion(), cfg["region"], nil
	}}

	cfg := staticKeysFor("111122223333")
	cfg["regions"] = "me-south-1"
	res, err := c.Collect(t.Context(), cfg)

	require.NoError(t, err)
	require.Empty(t, ec2Actions(), "no EC2 call ran in the region")
	var gd *finding.Finding
	for i := range res.Findings {
		if res.Findings[i].CheckID == guardDutyListingUnreadCheckID {
			gd = &res.Findings[i]
		}
	}
	require.NotNil(t, gd, "the GuardDuty listing that could not connect is unread")
	require.Contains(t, gd.Description, "me-south-1: endpoint unreachable from the collector's network: connection refused")
	require.Contains(t, gd.Remediation, "Let the collector's network reach GuardDuty in me-south-1")
	require.NotContains(t, res.ReadScopes, "me-south-1")
	require.Equal(t, []string{"me-south-1"}, res.UnreadScopes)
	var note string
	for _, r := range res.PartialReasons {
		if strings.Contains(r, "unreachable from the collector's network") {
			note = r
		}
	}
	require.Regexp(t, `me-south-1 \(EC2 endpoint: connection refused; [1-9]\d* of its \d+ other service reads could not connect either\)`, note,
		"GuardDuty's reads are counted; the rest answered")
	for _, e := range res.CompletedEnumerations {
		require.False(t, strings.HasPrefix(e.Scope, "me-south-1/ec2:"), "no EC2 listing ran: %s", e.Scope)
	}
}

// A region neither of whose probed endpoints connects is skipped whole, within
// the probe's bound: none of its tasks run (Lambda's endpoint is dialled once,
// by the probe), and the note names both endpoints.
func TestCollect_FullyUnreachableRegionIsSkippedWhole(t *testing.T) {
	noNetworkCfg(t)
	lowConnectTimeout(t, 200*time.Millisecond)
	var lambdaConns atomic.Int32
	t.Setenv("AWS_ENDPOINT_URL_LAMBDA", "http://"+holdingProxy(t, &lambdaConns))
	c := &Collector{newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] == "me-south-1" {
			return probeEC2{fakeEC2: fakeRegion(), err: refusedErr}, "me-south-1", nil
		}
		return fakeRegion(), cfg["region"], nil
	}}

	res, err := c.Collect(t.Context(), map[string]string{"aws_access_key_id": "AKIA", "aws_secret_access_key": "secret", "regions": "me-south-1"})

	require.NoError(t, err)
	t.Logf("fully unreachable region skipped after %s (probe bound %s)", res.ScopeDurations["me-south-1"], probeTimeout())
	require.Less(t, res.ScopeDurations["me-south-1"], probeTimeout()+time.Second)
	require.Equal(t, int32(1), lambdaConns.Load(), "only the probe reached for Lambda: the region's Lambda task did not run")
	require.NotContains(t, res.ReadScopes, "me-south-1")
	var note string
	for _, r := range res.PartialReasons {
		if strings.Contains(r, "unreachable from the collector's network") {
			note = r
		}
	}
	require.Contains(t, note, "me-south-1 (EC2 endpoint: connection refused; Lambda endpoint: no answer within "+probeTimeout().String()+"; nothing in it read)")
}

// A GuardDuty listing that could not connect is unread for the network: the
// finding says so, and tells the owner to fix the egress there, permissions
// only where a permission was the problem.
func TestGuardDutyUnread_UnreachableListingNamesTheEgress(t *testing.T) {
	u := &guardDutyUnread{regions: map[string]string{}}
	u.failed("me-south-1", refusedErr)
	u.failed("eu-west-1", &smithy.GenericAPIError{Code: "AccessDeniedException"})
	var res collect.Result
	u.apply(&res, "111122223333", time.Now())
	require.Len(t, res.Findings, 1)
	f := res.Findings[0]
	require.Contains(t, f.Description, "me-south-1: endpoint unreachable from the collector's network: connection refused")
	require.Contains(t, f.Remediation, "Grant the connector's role guardduty:ListDetectors, ListFindings and GetFindings in eu-west-1,")
	require.Contains(t, f.Remediation, "Let the collector's network reach GuardDuty in me-south-1")
	require.NotContains(t, f.Remediation, "in eu-west-1, me-south-1", "no permission advice for the unreachable region")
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
	require.Equal(t, []string{"down", "big", "other"}, res.UnreadScopes)
	require.Equal(t, []string{"big"}, res.ReadScopes, "big led the sweep once down was skipped")
}

// guardDutyServer answers like an account with GuardDuty disabled in every
// region (no detector: a complete, empty listing) and every other read empty.
func guardDutyServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// downIn is a second probe that cannot connect in region and answers
// everywhere else.
func downIn(region string) func(map[string]string) func(context.Context) error {
	return func(rcfg map[string]string) func(context.Context) error {
		return func(context.Context) error {
			if rcfg["region"] == region {
				return refusedErr
			}
			return nil
		}
	}
}

// A region skipped whole as unreachable is unread to every ledger: with the
// GuardDuty listing complete in the region beside it, the account's
// listing-unread finding stays open, naming the skipped region, and nothing
// in that region is closed or complete.
func TestCollect_FullyUnreachableRegionKeepsGuardDutyUnread(t *testing.T) {
	noNetworkCfg(t)
	t.Setenv("AWS_ENDPOINT_URL", guardDutyServer(t))
	c := &Collector{
		newClient: func(_ context.Context, cfg map[string]string) (ec2API, string, error) {
			if cfg["region"] == "me-south-1" {
				return probeEC2{fakeEC2: fakeRegion(), err: refusedErr}, "me-south-1", nil
			}
			return fakeRegion(), cfg["region"], nil
		},
		newOtherProbe: downIn("me-south-1"),
	}
	cfg := staticKeysFor("111122223333")
	cfg["regions"] = "me-south-1,us-east-1"

	res, err := c.Collect(t.Context(), cfg)

	require.NoError(t, err)
	require.Contains(t, completedScopes(res), "us-east-1/"+collect.GuardDutyFindingsFamily, "us-east-1's listing was read in full")
	require.Contains(t, res.UnreadScopes, "me-south-1")
	require.Empty(t, res.ClosedFindings, "the listing-unread finding is not closed")
	var gd *finding.Finding
	for i := range res.Findings {
		if res.Findings[i].CheckID == guardDutyListingUnreadCheckID {
			gd = &res.Findings[i]
		}
	}
	require.NotNil(t, gd, "the finding stays open")
	require.Equal(t, "me-south-1", gd.Metadata["guardduty_unread_regions"])
	require.Contains(t, gd.Remediation, "Let the collector's network reach GuardDuty in me-south-1")
	for scope := range completedScopes(res) {
		require.False(t, strings.HasPrefix(scope, "me-south-1/"), "nothing in the skipped region is complete, so nothing there is closed or deleted: %s", scope)
	}
}

// With EC2 unreachable and every other call refused, the region is reported
// unreachable, not denied: what was not read there is the network's. (A
// fully refused credentialed region cannot be staged end to end here: several
// collectors read past a refusal, and S3 Control's account-prefixed host does
// not resolve against a local endpoint.)
func TestReportDenied_UnreachableWins(t *testing.T) {
	require.True(t, reportDenied(true, ""))
	require.False(t, reportDenied(true, "connection refused"), "an EC2-unreachable region is not reported denied")
	require.False(t, reportDenied(false, ""))
	require.False(t, reportDenied(false, "connection refused"))
}

// A probe that waited out its bound on STS (credentials that expired after
// settleCredentials got them, and STS gone silent since) is STS's verdict, not
// the region's.
func TestProbeRegion_SilentSTSIsTheCredentialsVerdict(t *testing.T) {
	lowConnectTimeout(t, 10*time.Millisecond)
	silentSTS := func(ctx context.Context) error {
		<-ctx.Done()
		return sdkSendErr(&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: ctx.Err()})
	}
	require.Equal(t, regionProbe{credentials: credentialsFault(stsSource, "no answer within "+probeTimeout().String())},
		probeRegion(t.Context(), probeEC2{fakeEC2: &fakeEC2{}}, silentSTS, "r1"))
}

// An attempt fails to connect on a connect failure, or on a deadline its own
// context did not set: net/http's minute for a CONNECT answer through an
// https:// proxy. The caller's own deadline is not one.
func TestFailedToConnect(t *testing.T) {
	require.True(t, failedToConnect(t.Context(), refusedErr))
	require.True(t, failedToConnect(t.Context(), sdkSendErr(context.DeadlineExceeded)), "net/http's CONNECT deadline")
	require.False(t, failedToConnect(t.Context(), &smithy.GenericAPIError{Code: "AccessDenied"}))
	ended, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	<-ended.Done()
	require.False(t, failedToConnect(ended, sdkSendErr(context.DeadlineExceeded)), "the caller's own deadline")
}

// A region skipped in part and also cut by the deadline is unread and left in
// the budget note; one only skipped is named unreachable.
func TestSweepLedger_Skipped(t *testing.T) {
	var l sweepLedger
	l.skipped("down", nil)
	l.skipped("down-and-cut", context.DeadlineExceeded)
	require.Equal(t, []string{"down", "down-and-cut"}, l.unread)
	require.Equal(t, []string{"down"}, l.unreachable)
	require.Empty(t, l.read)
}

// assumeRoleXML is STS's answer to AssumeRole.
const assumeRoleXML = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>` +
	`<Credentials><AccessKeyId>ASIATEST</AccessKeyId><SecretAccessKey>secret</SecretAccessKey><SessionToken>token</SessionToken>` +
	`<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>` +
	`<AssumedRoleUser><Arn>arn:aws:sts::111122223333:assumed-role/graph/s</Arn><AssumedRoleId>AROATEST:s</AssumedRoleId></AssumedRoleUser>` +
	`</AssumeRoleResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></AssumeRoleResponse>`

// heldSTSServer answers every call 400, except AssumeRole: it holds the first
// holdFirst of those until the caller gives up, and answers the rest. calls
// counts every request, by Action.
func heldSTSServer(t *testing.T, holdFirst int) (endpoint string, assumes *atomic.Int32, calls func(action string) int) {
	t.Helper()
	assumes = &atomic.Int32{}
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(body))
		mu.Lock()
		seen[v.Get("Action")]++
		mu.Unlock()
		if v.Get("Action") != "AssumeRole" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if int(assumes.Add(1)) <= holdFirst {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(w, assumeRoleXML)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, assumes, func(action string) int {
		mu.Lock()
		defer mu.Unlock()
		return seen[action]
	}
}

// lowReadTimeout shortens awsReadTimeout for one test.
func lowReadTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := awsReadTimeout
	awsReadTimeout = d
	t.Cleanup(func() { awsReadTimeout = prev })
}

// roleCollector sweeps me-south-1 with a role, its clients the real ones.
func roleCollector() (*Collector, map[string]string) {
	c := &Collector{newClient: func(ctx context.Context, cfg map[string]string) (ec2API, string, error) {
		if cfg["region"] != "me-south-1" {
			return &fakeEC2{}, cfg["region"], nil // the opt-in lookup
		}
		return defaultClient(ctx, cfg)
	}}
	return c, map[string]string{
		"aws_access_key_id": "AKIA", "aws_secret_access_key": "secret", "aws_account_id": "111122223333",
		"role_arn": "arn:aws:iam::111122223333:role/graph", "regions": "me-south-1",
	}
}

// A fetch whose first AssumeRole waits out a whole read window, then
// succeeds, is a working account: the credentials come in, cached for every
// call after.
func TestSettleCredentials_AnAnswerPastOneReadWindowIsNoVerdict(t *testing.T) {
	isolatedAWSConfig(t)
	lowConnectTimeout(t, 200*time.Millisecond)
	lowReadTimeout(t, time.Second)
	lowCredentialBound(t, 10*time.Second)
	endpoint, assumes, _ := heldSTSServer(t, 1)
	t.Setenv("AWS_ENDPOINT_URL", endpoint)
	_, cfg := roleCollector()
	cfg["region"] = "me-south-1"
	ctx := withConfigCache(t.Context())

	started := time.Now()
	fault, cut := settleCredentials(ctx, cfg)

	require.Empty(t, fault)
	require.False(t, cut)
	require.Greater(t, time.Since(started), awsReadTimeout, "the first AssumeRole waited out its read window")
	require.Equal(t, int32(2), assumes.Load())
	require.NoError(t, fetchCredentials(ctx, cfg))
	require.Equal(t, int32(2), assumes.Load(), "every later call is served from the sweep's cache")
}

// STS answering the fetch with a refusal is not the network's: no verdict,
// and the tasks fail on it as ever.
func TestSettleCredentials_ARefusalIsNotUnreachable(t *testing.T) {
	isolatedAWSConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error><RequestId>1</RequestId></ErrorResponse>`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	_, cfg := roleCollector()
	cfg["region"] = "me-south-1"

	class, cut := settleCredentials(withConfigCache(t.Context()), cfg)

	require.Empty(t, class)
	require.False(t, cut)
}

// An STS that never answers fails the sweep within the credential bound,
// before the account check is ever sent, and the error names STS.
func TestCollect_SilentSTSStopsTheSweepWithinBounds(t *testing.T) {
	isolatedAWSConfig(t)
	lowConnectTimeout(t, 200*time.Millisecond)
	lowReadTimeout(t, time.Second) // so the abandoned AssumeRole ends with the test
	lowCredentialBound(t, 3*time.Second)
	endpoint, _, calls := heldSTSServer(t, 1<<30)
	t.Setenv("AWS_ENDPOINT_URL", endpoint)
	c, cfg := roleCollector()
	c.newSTS = defaultSTS

	started := time.Now()
	_, err := c.Collect(t.Context(), cfg)
	took := time.Since(started)

	t.Logf("silent STS failed the sweep after %s (credential bound %s)", took, credentialBound)
	require.ErrorContains(t, err, "STS endpoint unreachable from the collector's network (no answer within 3s): credentials could not be obtained")
	require.Less(t, took, credentialBound+2*time.Second)
	require.Zero(t, calls("GetCallerIdentity"), "the account check never ran")
	require.Zero(t, calls("DescribeRegions"), "nor did the region listing")
}

// An https:// proxy carries CONNECT inside TLS, where the connection-level
// CONNECT bound cannot see it; the probe's own bound still finds the region
// unreachable when that proxy holds the CONNECT.
func TestHTTPSProxy_HeldConnectIsBoundOnlyByTheProbe(t *testing.T) {
	isolatedAWSConfig(t)
	lowConnectTimeout(t, 200*time.Millisecond)
	release := make(chan struct{})
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(proxy.Close)
	t.Cleanup(func() { close(release) })
	viaTLSProxy := awsHTTPClient().WithTransportOptions(func(tr *http.Transport) {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "https", Host: proxy.Listener.Addr().String()})
		tr.TLSClientConfig.InsecureSkipVerify = true // the test proxy's own certificate
	})
	client := endpointEC2(t, staticKeys, "https://ec2.me-south-1.amazonaws.com", viaTLSProxy)

	started := time.Now()
	got := probeRegion(t.Context(), client, nil, "me-south-1")

	require.Equal(t, regionProbe{ec2: "no answer within " + probeTimeout().String()}, got)
	require.Less(t, time.Since(started), probeTimeout()+time.Second)
}
