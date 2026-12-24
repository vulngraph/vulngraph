package mcp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The live AWS reads run on the worker: every connector's role trusts only
// the worker's identity, so an AssumeRole from serve is always denied. Serve's
// live tools call this route over the worker's internal RPC listener, which
// already carries the graph RPC and its shared secret (GRAPH_RPC_SECRET).
const (
	// LiveRPCPath is the worker route for one live AWS read.
	LiveRPCPath = "/internal/live/aws"
	// LiveRPCCallTimeout bounds one read on the worker, AWS calls included.
	// It stays under the internal listener's write deadline (graphstore
	// rpcWriteTimeout, at least 40s), so the classified answer is written.
	LiveRPCCallTimeout = 20 * time.Second
	// liveRPCClientTimeout is serve's wait: the worker's budget plus transit.
	liveRPCClientTimeout = LiveRPCCallTimeout + 5*time.Second
	// liveRPCMaxBodyBytes caps a request: five short strings and two ints.
	liveRPCMaxBodyBytes = 16 << 10
	// liveRPCMaxResultBytes caps an answer. The largest legitimate one is 200
	// CloudTrail events; a result over it is refused, never cut short.
	liveRPCMaxResultBytes = 2 << 20
	// liveMaxConnectorIDLen and liveMaxResourceLen bound the identifiers. The
	// longest real resource is an IAM role ARN (2048 characters).
	liveMaxConnectorIDLen = 128
	liveMaxResourceLen    = 2048
)

// LiveAWSReader is everything the worker route can ask AWS for: six reads.
// It is declared apart from LiveAWSCaller so that it is the route's own
// surface, pinned by TestLiveAWSReader_IsExactlyTheReads: the worker passes a
// LiveAWSCallerImpl, which also has GetObject and GetRole, and neither may be
// reachable over the RPC. region is the AWS region to read in; empty means the
// connector's home region.
type LiveAWSReader interface {
	DescribeEC2Instance(ctx context.Context, connectorID, region, instanceID string) (map[string]any, error)
	DescribeSecurityGroup(ctx context.Context, connectorID, region, sgID string) (map[string]any, error)
	DescribeLoadBalancer(ctx context.Context, connectorID, region, lb string) (map[string]any, error)
	ListRolePolicies(ctx context.Context, connectorID, region, roleName string) (map[string]any, error)
	DescribeBucket(ctx context.Context, connectorID, region, bucketName string) (map[string]any, error)
	LookupCloudTrailEvents(ctx context.Context, connectorID, region, resourceID string, hours, limit int) ([]map[string]any, error)
}

// liveRPCAction is one allow-listed live read: the AWS API operations it
// performs, all read-only, and how it runs.
type liveRPCAction struct {
	awsOperations []string
	run           func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error)
}

// liveRPCActions is the complete set of reads the worker performs for serve.
// It is the live_aws_describe actions (list_attached_role_policies is an alias
// serve sends as list_role_policies) plus the CloudTrail lookup. Nothing else
// — not GetObject, not GetRole, not any write — is reachable over the RPC.
var liveRPCActions = map[string]liveRPCAction{
	"describe_instance": {
		awsOperations: []string{"ec2:DescribeInstances"},
		run: func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error) {
			res, err := live.DescribeEC2Instance(ctx, req.ConnectorID, req.Region, req.Resource)
			return liveRPCResponse{Result: res}, err
		},
	},
	"describe_security_group": {
		awsOperations: []string{"ec2:DescribeSecurityGroups"},
		run: func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error) {
			res, err := live.DescribeSecurityGroup(ctx, req.ConnectorID, req.Region, req.Resource)
			return liveRPCResponse{Result: res}, err
		},
	},
	"describe_load_balancer": {
		awsOperations: []string{
			"elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeLoadBalancerAttributes",
			"elasticloadbalancing:DescribeListeners", "elasticloadbalancing:DescribeRules",
		},
		run: func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error) {
			res, err := live.DescribeLoadBalancer(ctx, req.ConnectorID, req.Region, req.Resource)
			return liveRPCResponse{Result: res}, err
		},
	},
	"list_role_policies": {
		awsOperations: []string{"iam:ListRolePolicies", "iam:ListAttachedRolePolicies"},
		run: func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error) {
			res, err := live.ListRolePolicies(ctx, req.ConnectorID, req.Region, req.Resource)
			return liveRPCResponse{Result: res}, err
		},
	},
	"describe_bucket": {
		awsOperations: []string{"s3:GetBucketLocation", "s3:GetBucketPolicy"},
		run: func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error) {
			res, err := live.DescribeBucket(ctx, req.ConnectorID, req.Region, req.Resource)
			return liveRPCResponse{Result: res}, err
		},
	},
	"lookup_cloudtrail_events": {
		awsOperations: []string{"cloudtrail:LookupEvents"},
		run: func(ctx context.Context, live LiveAWSReader, req liveRPCRequest) (liveRPCResponse, error) {
			hours := clamp(req.Hours, defaultTrailHours, 1, maxTrailHours)
			limit := clamp(req.Limit, defaultTrailLimit, 1, maxTrailLimit)
			events, err := live.LookupCloudTrailEvents(ctx, req.ConnectorID, req.Region, req.Resource, hours, limit)
			if events == nil {
				events = []map[string]any{}
			}
			return liveRPCResponse{Events: events}, err
		},
	},
}

// liveRPCRequest is the body of POST LiveRPCPath.
type liveRPCRequest struct {
	Action      string `json:"action"`
	ConnectorID string `json:"connector_id"`
	Resource    string `json:"resource"`
	// Region is the AWS region to read in (validLiveRegion); empty means the
	// connector's home region.
	Region string `json:"region,omitempty"`
	Hours  int    `json:"hours,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// liveRPCResponse carries a describe's Result or a lookup's Events.
type liveRPCResponse struct {
	Result map[string]any   `json:"result,omitempty"`
	Events []map[string]any `json:"events,omitempty"`
}

// liveConnectorGetter is the slice of connector.Service the worker route needs.
type liveConnectorGetter interface {
	Get(ctx context.Context, id string) (connector.Connector, error)
}

// LiveRPCHandler serves the live AWS reads on the worker's internal RPC.
type LiveRPCHandler struct {
	live       LiveAWSReader
	connectors liveConnectorGetter
	secret     string
}

// NewLiveRPCHandler builds the worker route. secret is GRAPH_RPC_SECRET. The
// route checks it itself rather than trusting the listener: the listener
// serves unauthenticated under GRAPH_RPC_INSECURE=true, and an unauthenticated
// route here would be an open proxy into every connected AWS account. With no
// secret the route refuses every request.
func NewLiveRPCHandler(live LiveAWSReader, connectors liveConnectorGetter, secret string) *LiveRPCHandler {
	return &LiveRPCHandler{live: live, connectors: connectors, secret: secret}
}

// Register mounts the route on the internal RPC mux.
func (h *LiveRPCHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+LiveRPCPath, h.Read)
}

// Read handles POST LiveRPCPath.
func (h *LiveRPCHandler) Read(w http.ResponseWriter, r *http.Request) {
	if h.secret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get(explore.EngineRPCAuthHeader)), []byte(h.secret)) != 1 {
		errs.WriteHTTPError(w, errs.Forbidden("internal RPC: invalid or missing auth"))
		return
	}
	// Live reads are not account-scoped: an account-limited caller is refused
	// in serve before it gets here. A scope reaching the worker means serve
	// changed, and answering it from the whole connector would widen the read.
	if _, scoped := estatescope.From(r.Context()); scoped {
		errs.WriteHTTPError(w, errs.Forbidden("live reads take no account scope"))
		return
	}
	var req liveRPCRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, liveRPCMaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeLiveRPCError(w, &LiveAWSError{Op: "live_aws", Class: LiveErrInvalidArgument})
		return
	}
	action, ok := liveRPCActions[req.Action]
	if !ok {
		writeLiveRPCError(w, &LiveAWSError{Op: "live_aws", Class: LiveErrInvalidArgument})
		return
	}
	op := "live_aws." + req.Action
	ctx, cancel := context.WithTimeout(r.Context(), LiveRPCCallTimeout)
	defer cancel()

	resp, err := h.read(ctx, action, req)
	if err == nil {
		var body []byte
		if body, err = json.Marshal(resp); err == nil && len(body) > liveRPCMaxResultBytes {
			err = &LiveAWSError{Op: op, Class: LiveErrResultTooLarge}
		}
		if err == nil {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
			return
		}
	}
	le := classifyLiveAWSError(op, err)
	log.FromContext(r.Context()).Warn().Err(err).Str("action", req.Action).Str("connector_id", req.ConnectorID).
		Str("class", string(le.Class)).Msg("live aws read failed")
	writeLiveRPCError(w, le)
}

// read checks the request and runs the action.
func (h *LiveRPCHandler) read(ctx context.Context, action liveRPCAction, req liveRPCRequest) (liveRPCResponse, error) {
	if err := validLiveIdentifier(req.ConnectorID, liveMaxConnectorIDLen); err != nil {
		return liveRPCResponse{}, fmt.Errorf("connector_id: %w", err)
	}
	if err := validLiveIdentifier(req.Resource, liveMaxResourceLen); err != nil {
		return liveRPCResponse{}, fmt.Errorf("resource: %w", err)
	}
	if req.Region != "" && !validLiveRegion(req.Region) {
		return liveRPCResponse{}, fmt.Errorf("region: %w", errLiveInvalidArgument)
	}
	c, err := h.connectors.Get(ctx, req.ConnectorID)
	if err != nil {
		return liveRPCResponse{}, fmt.Errorf("connector %q: %w", req.ConnectorID, err)
	}
	if c.Type != connector.TypeAWS && c.Type != connector.TypeAWSOrg {
		return liveRPCResponse{}, fmt.Errorf("connector %q is %s, not AWS: %w", req.ConnectorID, c.Type, errLiveInvalidArgument)
	}
	if !c.Enabled {
		return liveRPCResponse{}, fmt.Errorf("connector %q is disabled: %w", req.ConnectorID, errLiveInvalidArgument)
	}
	return action.run(ctx, h.live, req)
}

// validLiveIdentifier refuses an empty, overlong or control-character value.
func validLiveIdentifier(s string, maxLen int) error {
	if s == "" || len(s) > maxLen || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return errLiveInvalidArgument
	}
	return nil
}

// writeLiveRPCError answers with the class as the problem detail; serve
// decodes it back into a LiveAWSError.
func writeLiveRPCError(w http.ResponseWriter, le *LiveAWSError) {
	detail := string(le.Class)
	var err error
	switch le.Class {
	case LiveErrInvalidArgument:
		err = errs.InvalidInput(detail)
	case LiveErrNotFound, LiveErrConnectorNotFound:
		err = errs.NotFound(detail)
	case LiveErrPermission:
		err = errs.Forbidden(detail)
	case LiveErrCredential, LiveErrResultTooLarge:
		err = errs.Unprocessable(detail)
	case LiveErrThrottled, LiveErrUpstream:
		err = errs.Unavailable(detail)
	default:
		err = errs.Internal(detail)
	}
	errs.WriteHTTPError(w, err)
}
