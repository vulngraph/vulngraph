package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// LiveAWSRPCClient implements LiveAWSCaller for serve by asking the worker,
// whose identity is the one every connector role trusts, to make the read.
type LiveAWSRPCClient struct {
	baseURL string
	secret  string
	client  *http.Client
}

// NewLiveAWSRPCClient dials the worker's internal RPC at baseURL
// (GRAPH_RPC_URL) with the shared secret (GRAPH_RPC_SECRET).
func NewLiveAWSRPCClient(baseURL, secret string) *LiveAWSRPCClient {
	client := safenet.NewInternal(liveRPCClientTimeout)
	// The secret rides in a custom header, which net/http copies onto a
	// redirect to any host. The worker never redirects; a 3xx is a failure.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &LiveAWSRPCClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		client:  client,
	}
}

// DescribeEC2Instance asks the worker for describe_instance.
func (c *LiveAWSRPCClient) DescribeEC2Instance(ctx context.Context, connectorID, region, instanceID string) (map[string]any, error) {
	return c.describe(ctx, "DescribeEC2Instance", "describe_instance", connectorID, region, instanceID)
}

// DescribeSecurityGroup asks the worker for describe_security_group.
func (c *LiveAWSRPCClient) DescribeSecurityGroup(ctx context.Context, connectorID, region, sgID string) (map[string]any, error) {
	return c.describe(ctx, "DescribeSecurityGroup", "describe_security_group", connectorID, region, sgID)
}

// DescribeLoadBalancer asks the worker for describe_load_balancer.
func (c *LiveAWSRPCClient) DescribeLoadBalancer(ctx context.Context, connectorID, region, lb string) (map[string]any, error) {
	return c.describe(ctx, "DescribeLoadBalancer", "describe_load_balancer", connectorID, region, lb)
}

// ListRolePolicies asks the worker for list_role_policies.
func (c *LiveAWSRPCClient) ListRolePolicies(ctx context.Context, connectorID, region, roleName string) (map[string]any, error) {
	return c.describe(ctx, "ListRolePolicies", "list_role_policies", connectorID, region, roleName)
}

// DescribeBucket asks the worker for describe_bucket.
func (c *LiveAWSRPCClient) DescribeBucket(ctx context.Context, connectorID, region, bucketName string) (map[string]any, error) {
	return c.describe(ctx, "DescribeBucket", "describe_bucket", connectorID, region, bucketName)
}

// LookupCloudTrailEvents asks the worker for lookup_cloudtrail_events and
// answers {"events", "count"}.
func (c *LiveAWSRPCClient) LookupCloudTrailEvents(ctx context.Context, connectorID, region, resourceID string, hours, limit int) (map[string]any, error) {
	resp, err := c.call(ctx, liveRPCRequest{
		Action: "lookup_cloudtrail_events", ConnectorID: connectorID, Region: region, Resource: resourceID, Hours: hours, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("LookupCloudTrailEvents: %w", err)
	}
	events := resp.Events
	if events == nil {
		events = []map[string]any{}
	}
	return map[string]any{"events": events, "count": len(events)}, nil
}

func (c *LiveAWSRPCClient) describe(ctx context.Context, op, action, connectorID, region, resource string) (map[string]any, error) {
	resp, err := c.call(ctx, liveRPCRequest{Action: action, ConnectorID: connectorID, Region: region, Resource: resource})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	return resp.Result, nil
}

func (c *LiveAWSRPCClient) call(ctx context.Context, in liveRPCRequest) (liveRPCResponse, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return liveRPCResponse{}, fmt.Errorf("encode: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+LiveRPCPath, bytes.NewReader(body))
	if err != nil {
		return liveRPCResponse{}, fmt.Errorf("request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(explore.EngineRPCAuthHeader, c.secret)
	resp, err := c.client.Do(req)
	if err != nil {
		return liveRPCResponse{}, rpcFailure(ctx, in.Action, errLiveRPCUnclassified, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return liveRPCResponse{}, liveRPCFailure(ctx, in.Action, resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, liveRPCMaxResultBytes+1))
	if err != nil {
		return liveRPCResponse{}, rpcFailure(ctx, in.Action, errLiveRPCUnclassified, fmt.Errorf("read: %w", err))
	}
	if len(raw) > liveRPCMaxResultBytes {
		return liveRPCResponse{}, &LiveAWSError{Op: "live_aws." + in.Action, Class: LiveErrResultTooLarge}
	}
	var out liveRPCResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return liveRPCResponse{}, rpcFailure(ctx, in.Action, errLiveRPCUnclassified, fmt.Errorf("decode: %w", err))
	}
	return out, nil
}

// liveRPCFailure decodes the worker's class back into a LiveAWSError. Any
// other failure stays unclassified: the caller must not read a missing route
// or a refused secret as an answer about the AWS resource. A 404 is the
// route missing (the mux answers it before any handler runs).
func liveRPCFailure(ctx context.Context, action string, resp *http.Response) error {
	var p errs.ErrorResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&p)
	if class, ok := liveErrorClassFor(p.Detail); ok {
		return &LiveAWSError{Op: "live_aws." + action, Class: class}
	}
	sentinel := errLiveRPCUnclassified
	if resp.StatusCode == http.StatusNotFound {
		sentinel = errLiveRPCNotServed
	}
	return rpcFailure(ctx, action, sentinel, fmt.Errorf("HTTP %d", resp.StatusCode))
}

// rpcFailure logs the detail of an RPC failure and returns only the fixed
// sentinel: the detail can carry the worker's in-cluster URL or address,
// which an agent or a chat user must not see.
func rpcFailure(ctx context.Context, action string, sentinel liveRPCError, detail error) error {
	log.FromContext(ctx).Warn().Err(detail).Str("action", action).Msg(sentinel.Error())
	return sentinel
}
