package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"sync"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func methodNames(t reflect.Type) []string {
	names := make([]string, 0, t.NumMethod())
	for i := range t.NumMethod() {
		names = append(names, t.Method(i).Name)
	}
	sort.Strings(names)
	return names
}

// The real read-only guarantee: the worker route can call nothing but these
// six reads, whatever the caller it is handed (LiveAWSCallerImpl also has
// GetObject and GetRole). Serve's interface carries the same six.
func TestLiveAWSReader_IsExactlyTheReads(t *testing.T) {
	reads := []string{"DescribeBucket", "DescribeEC2Instance", "DescribeLoadBalancer", "DescribeSecurityGroup", "ListRolePolicies", "LookupCloudTrailEvents"}
	require.Equal(t, reads, methodNames(reflect.TypeFor[LiveAWSReader]()))
	require.Equal(t, reads, methodNames(reflect.TypeFor[LiveAWSCaller]()))

	field, ok := reflect.TypeFor[LiveRPCHandler]().FieldByName("live")
	require.True(t, ok)
	require.Equal(t, reflect.TypeFor[LiveAWSReader](), field.Type, "the route holds the pinned interface, not a wider caller")
}

// An account scope on the RPC is refused: live reads are not account-scoped,
// and answering a scoped request from the whole connector would widen it.
func TestLiveRPC_RefusesAnAccountScope(t *testing.T) {
	live := &recordingLive{result: map[string]any{}}
	h := NewLiveRPCHandler(live, liveConnectors(), liveTestSecret)
	scope, ok := estatescope.New([]string{"111111111111"})
	require.True(t, ok)

	body, err := json.Marshal(liveRPCRequest{Action: "describe_instance", ConnectorID: "c1", Resource: "i-1"})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, LiveRPCPath, bytes.NewReader(body))
	req.Header.Set(explore.EngineRPCAuthHeader, liveTestSecret)
	req = req.WithContext(estatescope.With(req.Context(), scope))
	rec := httptest.NewRecorder()
	h.Read(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Empty(t, live.calls)
}

// The secret rides in a custom header that net/http would copy onto a
// redirect to any host; the client never follows one.
func TestLiveAWSRPCClient_FollowsNoRedirect(t *testing.T) {
	var mu sync.Mutex
	var leaked string
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		leaked = r.Header.Get(explore.EngineRPCAuthHeader)
		mu.Unlock()
	}))
	t.Cleanup(other.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	_, err := NewLiveAWSRPCClient(redirector.URL, liveTestSecret).DescribeEC2Instance(context.Background(), "c1", "", "i-1")
	require.ErrorIs(t, err, errLiveRPCUnclassified)
	mu.Lock()
	defer mu.Unlock()
	require.Empty(t, leaked, "the RPC secret followed a redirect")
}

// LookupEvents accepts at most 50 results a call: a larger limit pages with
// a fixed page size, and stops at the limit.
func TestLookupCloudTrailEvents_PagesAtFifty(t *testing.T) {
	type call struct {
		max   int
		token string
		key   string
	}
	var mu sync.Mutex
	var calls []call
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			MaxResults       int
			NextToken        string
			LookupAttributes []struct{ AttributeKey string }
		}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &in)
		mu.Lock()
		calls = append(calls, call{max: in.MaxResults, token: in.NextToken, key: in.LookupAttributes[0].AttributeKey})
		page := len(calls)
		mu.Unlock()
		if in.MaxResults > 50 {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"__type":"InvalidMaxResultsException","message":"too many"}`)
			return
		}
		events := make([]map[string]any, 0, in.MaxResults)
		for i := range in.MaxResults {
			events = append(events, map[string]any{"EventId": fmt.Sprintf("%s-%d-%d", in.LookupAttributes[0].AttributeKey, page, i), "EventName": "GetObject"})
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_ = json.NewEncoder(w).Encode(map[string]any{"Events": events, "NextToken": fmt.Sprintf("t%d", page)})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_CLOUDTRAIL", srv.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")

	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("eu-west-1")})
	events, err := caller.LookupCloudTrailEvents(context.Background(), "c1", "", "deploy", 24, 120)
	require.NoError(t, err)
	require.Len(t, events, 120)
	require.Equal(t, []call{
		{max: 50, key: "ResourceName"},
		{max: 50, token: "t1", key: "ResourceName"},
		{max: 50, token: "t2", key: "ResourceName"},
	}, calls)
}

// A bucket policy that could not be read is unknown, never "no policy".
func TestBucketPolicyFields(t *testing.T) {
	apiErr := func(code string) error {
		return &smithy.OperationError{ServiceID: "S3", OperationName: "GetBucketPolicy", Err: &smithy.GenericAPIError{Code: code}}
	}
	cases := map[string]struct {
		out  *s3.GetBucketPolicyOutput
		err  error
		want map[string]any
	}{
		"present":       {out: &s3.GetBucketPolicyOutput{Policy: awssdk.String(`{"Statement":[]}`)}, want: map[string]any{"policy": `{"Statement":[]}`, "policy_status": "present"}},
		"none":          {err: apiErr("NoSuchBucketPolicy"), want: map[string]any{"policy": nil, "policy_status": "none"}},
		"access denied": {err: apiErr("AccessDenied"), want: map[string]any{"policy": nil, "policy_status": "unknown", "policy_error": "permission_denied"}},
		"throttled":     {err: apiErr("SlowDown"), want: map[string]any{"policy": nil, "policy_status": "unknown", "policy_error": "throttled"}},
	}
	for name, tc := range cases {
		require.Equal(t, tc.want, bucketPolicyFields(tc.out, tc.err), name)
	}
}

// Empty pages that keep returning a token (or the same token) stop at a
// bounded page count instead of paging until the call timeout.
func TestLookupCloudTrailEvents_PagingIsBounded(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_ = json.NewEncoder(w).Encode(map[string]any{"Events": []any{}, "NextToken": "same"})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ENDPOINT_URL_CLOUDTRAIL", srv.URL)
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
	caller := NewLiveAWSCaller(&fakeConnectorConfig{cfg: staticConnectorCfg("eu-west-1")})
	events, err := caller.LookupCloudTrailEvents(context.Background(), "c1", "", "deploy", 24, 120)
	require.NoError(t, err)
	require.Empty(t, events)
	mu.Lock()
	defer mu.Unlock()
	require.LessOrEqual(t, calls, 2*2, "a repeated token stops each lookup attribute after its second page")
}
