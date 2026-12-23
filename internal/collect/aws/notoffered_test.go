package aws

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/connect"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// apiResponseErr is the chain the SDK returns for an AWS API error answered
// over HTTP: OperationError → ResponseError(status) → the API error.
func apiResponseErr(status int, code, message string) error {
	return &smithy.OperationError{
		ServiceID: "Connect", OperationName: "ListInstances",
		Err: &awshttp.ResponseError{
			RequestID: "req-1",
			ResponseError: &smithyhttp.ResponseError{
				Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
				Err:      &smithy.GenericAPIError{Code: code, Message: message},
			},
		},
	}
}

func TestApiRefusalIs(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"exact code, status and empty message", apiResponseErr(400, "InvalidRequestException", ""), true},
		{"wrapped by the collector", fmt.Errorf("collectConnect: %w", apiResponseErr(400, "InvalidRequestException", "")), true},
		{"a message the match does not expect", apiResponseErr(400, "InvalidRequestException", "Invalid instance id"), false},
		{"access denied", apiResponseErr(403, "AccessDeniedException", ""), false},
		{"access denied over a 400", apiResponseErr(400, "AccessDeniedException", ""), false},
		{"throttling", apiResponseErr(429, "ThrottlingException", ""), false},
		{"another 400 code", apiResponseErr(400, "ValidationException", ""), false},
		{"the right code at another status", apiResponseErr(500, "InvalidRequestException", ""), false},
		{"no HTTP response at all", &smithy.GenericAPIError{Code: "InvalidRequestException"}, false},
		{"not an API error", errors.New("InvalidRequestException"), false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, apiRefusalIs(tt.err, "InvalidRequestException", http.StatusBadRequest, ""))
		})
	}
}

func TestReadConnectInstancesClassifiesListFailure(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		notSetUp   bool
		deniedLike bool
	}{
		{"InvalidRequestException with no message", apiResponseErr(400, "InvalidRequestException", ""), true, false},
		{"AccessDenied", apiResponseErr(403, "AccessDeniedException", "not authorized"), false, true},
		{"throttling", apiResponseErr(429, "ThrottlingException", "Rate exceeded"), false, false},
		{"unknown 400", apiResponseErr(400, "InvalidParameterException", ""), false, false},
		{"InvalidRequestException with a message", apiResponseErr(400, "InvalidRequestException", "bad token"), false, false},
		{"server error", apiResponseErr(500, "InternalServiceException", ""), false, false},
		{"endpoint does not resolve", sdkDNSErr("connect.ap-south-1.amazonaws.com", true), false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := readConnectInstances(context.Background(), &fakeConnect{listErr: tt.err}, "ap-south-1", "1", time.Now())
			require.Error(t, err)
			require.Equal(t, tt.notSetUp, errors.Is(err, errServiceNotSetUp))
			require.Equal(t, tt.deniedLike, isPermanentAWSErr(err), "a denial stays a permanent failure")
		})
	}
}

// Only a first-page refusal is the service's "not set up" answer; the same 400
// on a later page is a listing that broke half way.
func TestReadConnectInstancesLaterPage400IsAFailure(t *testing.T) {
	client := &pagedFailingConnect{err: apiResponseErr(400, "InvalidRequestException", "")}
	_, err := readConnectInstances(context.Background(), client, "ap-south-1", "1", time.Now())
	require.Error(t, err)
	require.False(t, errors.Is(err, errServiceNotSetUp))
}

type pagedFailingConnect struct {
	fakeConnect
	err error
}

func (p *pagedFailingConnect) ListInstances(ctx context.Context, in *connect.ListInstancesInput, _ ...func(*connect.Options)) (*connect.ListInstancesOutput, error) {
	if in.NextToken != nil {
		return nil, p.err
	}
	return &connect.ListInstancesOutput{NextToken: awssdk.String("page-2")}, nil
}

// A "not set up" refusal withdraws a region-limited service like a missing
// endpoint does: no asset, no complete scope (so nothing previously seen there
// is retired), no skip. A service AWS runs everywhere never withdraws, and
// neither does any other failure.
func TestServiceNotSetUpIsWithdrawnNotCompleted(t *testing.T) {
	saved := regionalServices
	t.Cleanup(func() { regionalServices = saved })
	host := func(string) string { return "x.eu-west-1.amazonaws.com" }
	failing := func(err error) regionalFn {
		return whole(func(context.Context, map[string]string, string, string, time.Time) ([]asset.Asset, error) {
			return nil, err
		})
	}
	notSetUp := fmt.Errorf("read: %w: %w", errServiceNotSetUp, apiResponseErr(400, "InvalidRequestException", ""))
	regionalServices = []regionalService{
		{name: "limited", host: host, regionLimited: true, family: "x:things", types: []string{"x_thing"}, fn: failing(notSetUp)},
		{name: "everywhere", host: host, family: "x:everywhere", types: []string{"x_thing"}, fn: failing(notSetUp)},
		{name: "denied", host: host, regionLimited: true, family: "x:denied", types: []string{"x_thing"}, fn: failing(apiResponseErr(403, "AccessDeniedException", ""))},
		{name: "throttled", host: host, regionLimited: true, family: "x:throttled", types: []string{"x_thing"}, fn: failing(apiResponseErr(429, "ThrottlingException", ""))},
	}
	var skipped, withdrawn []string
	completed := map[string]int{}
	added := 0
	h := regionalHooks{
		unproven:   func() {},
		skip:       func(_ error, _, what string) { skipped = append(skipped, what) },
		notOffered: func(_ error, what string) { withdrawn = append(withdrawn, what) },
		complete:   func(region, family string, _ []string, n int) { completed[region+"/"+family] = n },
		add:        func(a []asset.Asset, _ bool, _ string) { added += len(a) },
	}
	cfg := map[string]string{"region": "eu-west-1", "aws_access_key_id": "AKIDEXAMPLE", "aws_secret_access_key": "x"}
	for _, task := range regionalServiceTasks(context.Background(), cfg, "eu-west-1", "1", time.Now(), h) {
		task()
	}
	require.Equal(t, []string{"limited service"}, withdrawn)
	require.ElementsMatch(t, []string{"everywhere service", "denied service", "throttled service"}, skipped)
	require.Empty(t, completed, "a withdrawn or failed scope is never claimed complete, so its stored assets are not retired")
	require.Zero(t, added)
}
