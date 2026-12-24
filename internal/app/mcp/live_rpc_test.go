package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/errs"
)

const liveTestSecret = "rpc-secret"

// recordingLive is a LiveAWSCaller that records what the worker route asked
// for and answers with a fixed result or error.
type recordingLive struct {
	LiveAWSReader
	calls        []string
	hours, limit int
	region       string
	deadline     time.Duration
	result       map[string]any
	events       []map[string]any
	err          error
}

func (f *recordingLive) record(ctx context.Context, name string) {
	f.calls = append(f.calls, name)
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
}

func (f *recordingLive) DescribeEC2Instance(ctx context.Context, _, region, _ string) (map[string]any, error) {
	f.record(ctx, "DescribeEC2Instance")
	f.region = region
	return f.result, f.err
}

func (f *recordingLive) DescribeSecurityGroup(ctx context.Context, _, region, _ string) (map[string]any, error) {
	f.record(ctx, "DescribeSecurityGroup")
	f.region = region
	return f.result, f.err
}

func (f *recordingLive) ListRolePolicies(ctx context.Context, _, region, _ string) (map[string]any, error) {
	f.record(ctx, "ListRolePolicies")
	f.region = region
	return f.result, f.err
}

func (f *recordingLive) DescribeBucket(ctx context.Context, _, region, _ string) (map[string]any, error) {
	f.record(ctx, "DescribeBucket")
	f.region = region
	return f.result, f.err
}

func (f *recordingLive) DescribeLoadBalancer(ctx context.Context, _, region, _ string) (map[string]any, error) {
	f.record(ctx, "DescribeLoadBalancer")
	f.region = region
	return f.result, f.err
}

func (f *recordingLive) LookupCloudTrailEvents(ctx context.Context, _, region, _ string, hours, limit int) ([]map[string]any, error) {
	f.record(ctx, "LookupCloudTrailEvents")
	f.region = region
	f.hours, f.limit = hours, limit
	return f.events, f.err
}

// fakeLiveConnectors answers Get from a fixed set; an unknown id is
// connector.ErrNotFound, as connector.Service reports it.
type fakeLiveConnectors map[string]connector.Connector

func (f fakeLiveConnectors) Get(_ context.Context, id string) (connector.Connector, error) {
	c, ok := f[id]
	if !ok {
		return connector.Connector{}, fmt.Errorf("Get: %w", connector.ErrNotFound)
	}
	return c, nil
}

func liveConnectors() fakeLiveConnectors {
	return fakeLiveConnectors{
		"c1":  {ID: "c1", Type: connector.TypeAWS, Enabled: true},
		"org": {ID: "org", Type: connector.TypeAWSOrg, Enabled: true},
		"gh":  {ID: "gh", Type: connector.TypeGitHub, Enabled: true},
		"off": {ID: "off", Type: connector.TypeAWS},
	}
}

// postLive sends one request to the worker route and returns the recorder.
func postLive(t *testing.T, h *LiveRPCHandler, secret string, body any) *httptest.ResponseRecorder {
	t.Helper()
	raw, ok := body.(string)
	if !ok {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		raw = string(b)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	req := httptest.NewRequest(http.MethodPost, LiveRPCPath, strings.NewReader(raw))
	if secret != "" {
		req.Header.Set(explore.EngineRPCAuthHeader, secret)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func liveClassOfResponse(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var p errs.ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &p), rec.Body.String())
	return p.Detail
}

// The allow-list is exactly the live_aws_describe actions plus the CloudTrail
// lookup, and every AWS operation behind it is a read.
func TestLiveRPCActions_AreTheReadOnlyAllowList(t *testing.T) {
	names := make([]string, 0, len(liveRPCActions))
	for name, a := range liveRPCActions {
		names = append(names, name)
		require.NotEmpty(t, a.awsOperations, name)
		for _, op := range a.awsOperations {
			_, verb, ok := strings.Cut(op, ":")
			require.True(t, ok, op)
			require.True(t, strings.HasPrefix(verb, "Describe") || strings.HasPrefix(verb, "List") ||
				strings.HasPrefix(verb, "Get") || strings.HasPrefix(verb, "Lookup"),
				"%s runs %s, which is not a read", name, op)
		}
	}
	sort.Strings(names)
	require.Equal(t, []string{
		"describe_bucket", "describe_instance", "describe_load_balancer", "describe_security_group",
		"list_role_policies", "lookup_cloudtrail_events",
	}, names)
}

func TestLiveRPC_RequiresTheSecret(t *testing.T) {
	body := liveRPCRequest{Action: "describe_instance", ConnectorID: "c1", Resource: "i-1"}
	for name, tc := range map[string]struct{ server, sent string }{
		"no header":         {server: liveTestSecret},
		"wrong secret":      {server: liveTestSecret, sent: "guess"},
		"server has none":   {server: ""},
		"none even if sent": {server: "", sent: "anything"},
	} {
		live := &recordingLive{}
		rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), tc.server), tc.sent, body)
		require.Equal(t, http.StatusForbidden, rec.Code, name)
		require.Empty(t, live.calls, name)
	}

	live := &recordingLive{result: map[string]any{"instance_id": "i-1"}}
	rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret, body)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, []string{"DescribeEC2Instance"}, live.calls)
}

func TestLiveRPC_RefusesActionsOutsideTheAllowList(t *testing.T) {
	for _, action := range []string{"", "get_object", "get_role", "terminate_instances", "list_attached_role_policies", "DESCRIBE_INSTANCE"} {
		live := &recordingLive{}
		rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
			liveRPCRequest{Action: action, ConnectorID: "c1", Resource: "x"})
		require.Equal(t, http.StatusBadRequest, rec.Code, action)
		require.Equal(t, string(LiveErrInvalidArgument), liveClassOfResponse(t, rec), action)
		require.Empty(t, live.calls, action)
	}

	want := map[string]string{
		"describe_instance": "DescribeEC2Instance", "describe_security_group": "DescribeSecurityGroup",
		"list_role_policies": "ListRolePolicies", "describe_bucket": "DescribeBucket",
		"describe_load_balancer":   "DescribeLoadBalancer",
		"lookup_cloudtrail_events": "LookupCloudTrailEvents",
	}
	for action, method := range want {
		live := &recordingLive{result: map[string]any{"ok": true}}
		rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
			liveRPCRequest{Action: action, ConnectorID: "c1", Resource: "x"})
		require.Equal(t, http.StatusOK, rec.Code, action)
		require.Equal(t, []string{method}, live.calls, action)
	}
}

func TestLiveRPC_ChecksTheConnector(t *testing.T) {
	cases := map[string]struct {
		id     string
		status int
		class  LiveErrorClass
	}{
		"unknown":    {id: "nope", status: http.StatusNotFound, class: LiveErrConnectorNotFound},
		"not AWS":    {id: "gh", status: http.StatusBadRequest, class: LiveErrInvalidArgument},
		"disabled":   {id: "off", status: http.StatusBadRequest, class: LiveErrInvalidArgument},
		"empty":      {id: "", status: http.StatusBadRequest, class: LiveErrInvalidArgument},
		"overlong":   {id: strings.Repeat("c", liveMaxConnectorIDLen+1), status: http.StatusBadRequest, class: LiveErrInvalidArgument},
		"control ch": {id: "c1\n", status: http.StatusBadRequest, class: LiveErrInvalidArgument},
	}
	for name, tc := range cases {
		live := &recordingLive{}
		rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
			liveRPCRequest{Action: "describe_instance", ConnectorID: tc.id, Resource: "i-1"})
		require.Equal(t, tc.status, rec.Code, name)
		require.Equal(t, string(tc.class), liveClassOfResponse(t, rec), name)
		require.Empty(t, live.calls, name)
	}

	live := &recordingLive{result: map[string]any{}}
	rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
		liveRPCRequest{Action: "describe_instance", ConnectorID: "org", Resource: "i-1"})
	require.Equal(t, http.StatusOK, rec.Code, "an AWS org connector reads too")
}

func TestLiveRPC_BoundsTheRequest(t *testing.T) {
	h := func(live *recordingLive) *LiveRPCHandler {
		return NewLiveRPCHandler(live, liveConnectors(), liveTestSecret)
	}

	for name, body := range map[string]any{
		"overlong resource": liveRPCRequest{Action: "describe_bucket", ConnectorID: "c1", Resource: strings.Repeat("b", liveMaxResourceLen+1)},
		"empty resource":    liveRPCRequest{Action: "describe_bucket", ConnectorID: "c1"},
		"unknown field":     `{"action":"describe_bucket","connector_id":"c1","resource":"b","account":"123456789012"}`,
		"oversize body":     `{"action":"describe_bucket","connector_id":"c1","resource":"` + strings.Repeat("b", liveRPCMaxBodyBytes) + `"}`,
	} {
		live := &recordingLive{}
		rec := postLive(t, h(live), liveTestSecret, body)
		require.Equal(t, http.StatusBadRequest, rec.Code, name)
		require.Empty(t, live.calls, name)
	}

	for _, tc := range []struct{ hours, limit, wantHours, wantLimit int }{
		{0, 0, defaultTrailHours, defaultTrailLimit},
		{1000, 100000, maxTrailHours, maxTrailLimit},
		{-3, -3, defaultTrailHours, defaultTrailLimit},
		{2, 5, 2, 5},
	} {
		live := &recordingLive{}
		rec := postLive(t, h(live), liveTestSecret, liveRPCRequest{
			Action: "lookup_cloudtrail_events", ConnectorID: "c1", Resource: "role", Hours: tc.hours, Limit: tc.limit,
		})
		require.Equal(t, http.StatusOK, rec.Code)
		require.Equal(t, tc.wantHours, live.hours, "%+v", tc)
		require.Equal(t, tc.wantLimit, live.limit, "%+v", tc)
	}
}

// A result over the cap is refused, never cut into a partial answer.
func TestLiveRPC_RefusesAnOversizeResult(t *testing.T) {
	live := &recordingLive{result: map[string]any{"policy": strings.Repeat("x", liveRPCMaxResultBytes)}}
	rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
		liveRPCRequest{Action: "describe_bucket", ConnectorID: "c1", Resource: "b"})
	require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	require.Equal(t, string(LiveErrResultTooLarge), liveClassOfResponse(t, rec))
	require.NotContains(t, rec.Body.String(), "xxxx")
}

func TestLiveRPC_RunsUnderACallTimeout(t *testing.T) {
	live := &recordingLive{result: map[string]any{}}
	rec := postLive(t, NewLiveRPCHandler(live, liveConnectors(), liveTestSecret), liveTestSecret,
		liveRPCRequest{Action: "describe_instance", ConnectorID: "c1", Resource: "i-1"})
	require.Equal(t, http.StatusOK, rec.Code)
	require.Positive(t, live.deadline)
	require.LessOrEqual(t, live.deadline, LiveRPCCallTimeout)
}

func TestClassifyLiveAWSError(t *testing.T) {
	api := func(code string) error {
		return &smithy.OperationError{ServiceID: "EC2", OperationName: "DescribeInstances",
			Err: &smithy.GenericAPIError{Code: code, Message: "arn:aws:iam::222222222222:role/secret-detail"}}
	}
	stsDenied := &smithy.OperationError{ServiceID: "EC2", OperationName: "DescribeInstances",
		Err: fmt.Errorf("get identity: %w", fmt.Errorf("failed to refresh cached credentials, %w",
			&smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole",
				Err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized to perform sts:AssumeRole"}}))}
	cases := map[string]struct {
		err  error
		want LiveErrorClass
	}{
		"assume role denied":     {stsDenied, LiveErrCredential},
		"connector config":       {fmt.Errorf("awsConfig: %w", errLiveCredentials), LiveErrCredential},
		"expired token":          {api("ExpiredToken"), LiveErrCredential},
		"ec2 unauthorized":       {api("UnauthorizedOperation"), LiveErrPermission},
		"iam access denied":      {api("AccessDenied"), LiveErrPermission},
		"cloudtrail denied":      {api("AccessDeniedException"), LiveErrPermission},
		"instance not found":     {api("InvalidInstanceID.NotFound"), LiveErrNotFound},
		"no such role":           {api("NoSuchEntity"), LiveErrNotFound},
		"no such bucket":         {api("NoSuchBucket"), LiveErrNotFound},
		"empty reservation":      {fmt.Errorf("x: %w", errLiveResourceNotFound), LiveErrNotFound},
		"connector missing":      {fmt.Errorf("Get: %w", connector.ErrNotFound), LiveErrConnectorNotFound},
		"group not found":        {api("InvalidGroup.NotFound"), LiveErrNotFound},
		"group id malformed":     {api("InvalidGroupId.Malformed"), LiveErrInvalidArgument},
		"no such balancer":       {api("LoadBalancerNotFound"), LiveErrNotFound},
		"throttled":              {api("Throttling"), LiveErrThrottled},
		"request limit":          {api("RequestLimitExceeded"), LiveErrThrottled},
		"malformed id":           {api("InvalidInstanceID.Malformed"), LiveErrInvalidArgument},
		"validation":             {api("ValidationError"), LiveErrInvalidArgument},
		"refused before calling": {fmt.Errorf("resource: %w", errLiveInvalidArgument), LiveErrInvalidArgument},
		"timeout":                {fmt.Errorf("x: %w", context.DeadlineExceeded), LiveErrUpstream},
		"aws fault":              {api("InternalError"), LiveErrUpstream},
		"plain error":            {errors.New("dial tcp: connection refused"), LiveErrUpstream},
	}
	for name, tc := range cases {
		got := classifyLiveAWSError("op", tc.err)
		require.Equal(t, tc.want, got.Class, name)
		require.NotContains(t, got.Error(), "arn:aws", name)
		require.NotContains(t, got.Error(), "sts:AssumeRole", name)
	}
}

// The live bug: serve's identity is not trusted, so the AssumeRole is denied.
// Through the worker route the real SDK error comes back as credential_error,
// with none of the SDK's text.
func TestLiveRPC_DeniedAssumeRoleIsACredentialError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type>`+
			`<Code>AccessDenied</Code><Message>User: arn:aws:sts::111111111111:assumed-role/serve/x is not authorized to perform: `+
			`sts:AssumeRole on resource: arn:aws:iam::222222222222:role/GraphReadOnly</Message></Error><RequestId>r1</RequestId></ErrorResponse>`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)
	t.Setenv("AWS_ENDPOINT_URL_EC2", srv.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAAMBIENT")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: map[string]string{
		"region": "eu-west-1", "role_arn": "arn:aws:iam::222222222222:role/GraphReadOnly",
	}})
	rec := postLive(t, NewLiveRPCHandler(caller, liveConnectors(), liveTestSecret), liveTestSecret,
		liveRPCRequest{Action: "describe_instance", ConnectorID: "c1", Resource: "i-1"})
	require.Equal(t, string(LiveErrCredential), liveClassOfResponse(t, rec), rec.Body.String())
	require.NotContains(t, rec.Body.String(), "arn:aws")
	require.NotContains(t, rec.Body.String(), "AccessDenied")
}

// A trusted role that lacks the permission is permission_denied, not a
// credential failure.
func TestLiveRPC_UnauthorizedReadIsPermissionDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `<Response><Errors><Error><Code>UnauthorizedOperation</Code>`+
			`<Message>You are not authorized to perform this operation. User: arn:aws:iam::222222222222:role/GraphReadOnly</Message>`+
			`</Error></Errors><RequestID>r2</RequestID></Response>`)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_EC2", srv.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("eu-west-1")})
	rec := postLive(t, NewLiveRPCHandler(caller, liveConnectors(), liveTestSecret), liveTestSecret,
		liveRPCRequest{Action: "describe_instance", ConnectorID: "c1", Resource: "i-1"})
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, string(LiveErrPermission), liveClassOfResponse(t, rec))
	require.NotContains(t, rec.Body.String(), "arn:aws")
}

// fakeWorker serves the real worker route over HTTP and returns a serve-side
// client pointed at it.
func fakeWorker(t *testing.T, live LiveAWSReader) *LiveAWSRPCClient {
	t.Helper()
	mux := http.NewServeMux()
	NewLiveRPCHandler(live, liveConnectors(), liveTestSecret).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return NewLiveAWSRPCClient(srv.URL, liveTestSecret)
}

func toolResultText(t *testing.T, resp rpcResponse) string {
	t.Helper()
	require.Nil(t, resp.Error)
	return resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
}

// Serve's MCP tools make no AWS call of their own: each read goes to the
// worker, and its answer (or its classified failure) comes back.
func TestLiveTools_CallThroughTheWorker(t *testing.T) {
	live := &recordingLive{
		result: map[string]any{"instance_id": "i-0abc", "state": "running"},
		events: []map[string]any{{"event_name": "GetCallerIdentity", "source_ip": "203.0.113.9"}},
	}
	h := NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil,
		&fakeSuppress{}, fakeWorker(t, live), &fakeConnectorLister{}, nil).WithAudit(&fakeAuditSink{})

	text := toolResultText(t, rpcCtx(t, adminCtx(), h, toolCall(t, "live_aws_describe", describeArgs)))
	require.Contains(t, text, "i-0abc")
	require.Contains(t, text, "running")

	text = toolResultText(t, rpcCtx(t, adminCtx(), h, toolCall(t, "live_aws_describe",
		map[string]any{"connector_id": "c1", "resource": "deploy", "action": "list_attached_role_policies"})))
	require.NotContains(t, text, "tool execution failed")

	text = toolResultText(t, rpcCtx(t, adminCtx(), h, toolCall(t, "get_cloudtrail_events",
		map[string]any{"connector_id": "c1", "resource_id": "deploy", "hours": 6, "limit": 9})))
	require.Contains(t, text, "203.0.113.9")
	require.Equal(t, []string{"DescribeEC2Instance", "ListRolePolicies", "LookupCloudTrailEvents"}, live.calls)
	require.Equal(t, 6, live.hours)
	require.Equal(t, 9, live.limit)

	live.err = &smithy.OperationError{ServiceID: "EC2", OperationName: "DescribeInstances",
		Err: &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "arn:aws:iam::222222222222:role/GraphReadOnly"}}
	resp := rpcCtx(t, adminCtx(), h, toolCall(t, "live_aws_describe", describeArgs))
	requireToolError(t, resp)
	text = toolErrorText(t, resp)
	require.Contains(t, text, string(LiveErrPermission))
	require.NotContains(t, text, "arn:aws")
}

func TestLiveAWSRPCClient_ClassifiesTheWorkersAnswer(t *testing.T) {
	live := &recordingLive{err: fmt.Errorf("x: %w", errLiveResourceNotFound)}
	_, err := fakeWorker(t, live).DescribeSecurityGroup(context.Background(), "c1", "", "sg-1")
	var le *LiveAWSError
	require.ErrorAs(t, err, &le)
	require.Equal(t, LiveErrNotFound, le.Class)

	// A refused secret or a missing route is not an answer about the resource.
	mux := http.NewServeMux()
	NewLiveRPCHandler(&recordingLive{}, liveConnectors(), liveTestSecret).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	for name, tc := range map[string]struct {
		c    *LiveAWSRPCClient
		want liveRPCError
	}{
		"wrong secret":  {NewLiveAWSRPCClient(srv.URL, "guess"), errLiveRPCUnclassified},
		"missing route": {NewLiveAWSRPCClient(srv.URL+"/elsewhere", liveTestSecret), errLiveRPCNotServed},
		"unreachable":   {NewLiveAWSRPCClient("http://127.0.0.1:1", liveTestSecret), errLiveRPCUnclassified},
	} {
		_, err := tc.c.DescribeEC2Instance(context.Background(), "c1", "", "i-1")
		require.ErrorIs(t, err, tc.want, name)
		require.False(t, errors.As(err, &le), name)
		require.NotContains(t, err.Error(), "127.0.0.1", "the worker's address never reaches the caller: %s", name)
	}
}
