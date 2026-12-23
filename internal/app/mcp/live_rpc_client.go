package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// errLiveRPCUnclassified is a worker answer that carries no known class: the
// route is missing (an older worker, or one still waiting for migrations), the
// RPC secret is wrong, or the worker is unreachable.
var errLiveRPCUnclassified = errors.New("live aws: worker RPC failed")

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
	return &LiveAWSRPCClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		client:  safenet.NewInternal(liveRPCClientTimeout),
	}
}

// DescribeEC2Instance asks the worker for describe_instance.
func (c *LiveAWSRPCClient) DescribeEC2Instance(ctx context.Context, connectorID, instanceID string) (map[string]any, error) {
	return c.describe(ctx, "DescribeEC2Instance", "describe_instance", connectorID, instanceID)
}

// DescribeSecurityGroup asks the worker for describe_security_group.
func (c *LiveAWSRPCClient) DescribeSecurityGroup(ctx context.Context, connectorID, sgID string) (map[string]any, error) {
	return c.describe(ctx, "DescribeSecurityGroup", "describe_security_group", connectorID, sgID)
}

// ListRolePolicies asks the worker for list_role_policies.
func (c *LiveAWSRPCClient) ListRolePolicies(ctx context.Context, connectorID, roleName string) (map[string]any, error) {
	return c.describe(ctx, "ListRolePolicies", "list_role_policies", connectorID, roleName)
}

// DescribeBucket asks the worker for describe_bucket.
func (c *LiveAWSRPCClient) DescribeBucket(ctx context.Context, connectorID, bucketName string) (map[string]any, error) {
	return c.describe(ctx, "DescribeBucket", "describe_bucket", connectorID, bucketName)
}

// LookupCloudTrailEvents asks the worker for lookup_cloudtrail_events.
func (c *LiveAWSRPCClient) LookupCloudTrailEvents(ctx context.Context, connectorID, resourceID string, hours, limit int) ([]map[string]any, error) {
	resp, err := c.call(ctx, liveRPCRequest{
		Action: "lookup_cloudtrail_events", ConnectorID: connectorID, Resource: resourceID, Hours: hours, Limit: limit,
	})
	if err != nil {
		return nil, fmt.Errorf("LookupCloudTrailEvents: %w", err)
	}
	return resp.Events, nil
}

func (c *LiveAWSRPCClient) describe(ctx context.Context, op, action, connectorID, resource string) (map[string]any, error) {
	resp, err := c.call(ctx, liveRPCRequest{Action: action, ConnectorID: connectorID, Resource: resource})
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
		return liveRPCResponse{}, fmt.Errorf("%w: %w", errLiveRPCUnclassified, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return liveRPCResponse{}, liveRPCError(in.Action, resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, liveRPCMaxResultBytes+1))
	if err != nil {
		return liveRPCResponse{}, fmt.Errorf("%w: read: %w", errLiveRPCUnclassified, err)
	}
	if len(raw) > liveRPCMaxResultBytes {
		return liveRPCResponse{}, &LiveAWSError{Op: "live_aws." + in.Action, Class: LiveErrResultTooLarge}
	}
	var out liveRPCResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return liveRPCResponse{}, fmt.Errorf("%w: decode: %w", errLiveRPCUnclassified, err)
	}
	return out, nil
}

// liveRPCError decodes the worker's class back into a LiveAWSError. Any
// other failure stays unclassified: the caller must not read a missing route
// or a refused secret as an answer about the AWS resource.
func liveRPCError(action string, resp *http.Response) error {
	var p errs.ErrorResponse
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&p)
	if class, ok := liveErrorClassFor(p.Detail); ok {
		return &LiveAWSError{Op: "live_aws." + action, Class: class}
	}
	return fmt.Errorf("%w: HTTP %d", errLiveRPCUnclassified, resp.StatusCode)
}
