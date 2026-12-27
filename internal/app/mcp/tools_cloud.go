package mcp

// The tools that reach a real cloud account: execute_action (mutations) and
// the live read tools. Both are gated beyond "authenticated": an MCP client is
// usually an LLM reading attacker-influenceable data, so a mutation needs a
// human's grant and a live read needs the configured role and leaves an audit
// row.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Auditor appends to the shared audit trail. *executor.CHAuditRepo implements it.
type Auditor interface {
	RecordAudit(ctx context.Context, e executor.AuditEvent) error
}

// Live read bounds: what one tool call may ask a cloud API for.
const (
	defaultTrailHours = 24
	maxTrailHours     = 72
	defaultTrailLimit = 50
	maxTrailLimit     = 200
)

// liveDescribeActionList names the live_aws_describe actions.
const liveDescribeActionList = "describe_instance, describe_security_group, describe_load_balancer, " +
	"list_role_policies, list_attached_role_policies, describe_bucket"

// auditActionLiveRead is the audit_events action for a live cloud read.
const auditActionLiveRead = "mcp.live_read"

// errGrantRequired is returned when execute_action is asked to mutate without
// a grant. It is surfaced to the client verbatim: it tells the human what to do.
var errGrantRequired = errors.New("execute_action needs an approval_token minted by a different admin " +
	"(POST /api/executor/approvals with \"agent\": true for the exact connector, action and params); " +
	"use dry_run to preview the plan without one")

// WithAudit attaches the audit sink for live cloud reads.
func (h *Handler) WithAudit(a Auditor) *Handler {
	h.audit = a
	return h
}

// WithLiveRole sets the minimum role for the live cloud tools (admin by default).
func (h *Handler) WithLiveRole(r auth.Role) *Handler {
	h.liveRole = r
	return h
}

// allowedLive reports whether the caller may use the live cloud tools.
func (h *Handler) allowedLive(ctx context.Context) (auth.User, bool) {
	u, ok := auth.UserFromContext(ctx)
	if !ok || !u.Role.Valid() {
		return auth.User{}, false
	}
	need := h.liveRole
	if !need.Valid() {
		need = auth.RoleAdmin // fail closed on an unset or unknown role
	}
	return u, u.Role.Privilege() >= need.Privilege()
}

// liveGate checks the role and writes the audit row BEFORE the read. A read
// that cannot be audited is refused: live cloud data is the one thing these
// tools return that the graph does not already hold.
func (h *Handler) liveGate(ctx context.Context, tool, connectorID string, args map[string]any) error {
	u, ok := h.allowedLive(ctx)
	if !ok {
		return errForbidden
	}
	if h.audit == nil {
		return nil
	}
	fields := map[string]any{"tool": tool, "args": args, "actor_user_id": u.ID}
	maps.Copy(fields, auth.CredentialAuditDetails(ctx))
	details, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("%s: audit: %w", tool, err)
	}
	actor := u.Email
	if actor == "" {
		actor = executor.AuditActorUnknown
	}
	if err := h.audit.RecordAudit(ctx, executor.AuditEvent{
		TS: time.Now().UTC(), Actor: actor, Action: auditActionLiveRead,
		TargetType: executor.AuditTargetConnector, TargetID: connectorID, Details: string(details),
	}); err != nil {
		return fmt.Errorf("%s: audit write failed, read refused: %w", tool, err)
	}
	return nil
}

// clamp bounds v to [lo, hi], using def when v was not given (<= 0).
func clamp(v, def, lo, hi int) int {
	if v <= 0 {
		v = def
	}
	return max(lo, min(v, hi))
}

func (h *Handler) registerExecuteAction(exec ActionExecutor) {
	h.register(tool{
		Name:        "execute_action",
		Annotations: annCloudChange,
		Description: "Execute a cloud remediation action on a connector. Connector must be read_write mode. " +
			"Admin only, and every real execution needs an approval_token minted by a DIFFERENT admin " +
			"(POST /api/executor/approvals with agent=true); without one only dry_run=true is accepted. " +
			"Available actions: " +
			"sg_rule_remove (AWS — revoke SG ingress rule, params: group_id, region, protocol, from_port, to_port, cidr), " +
			"iam_key_disable (AWS — disable IAM key, params: key_id, username, region, delete_key), " +
			"ec2_stop (AWS — stop instance, params: instance_id, region), " +
			"ec2_start (AWS — start instance, params: instance_id, region), " +
			"s3_block_public (AWS — block all public access on bucket, params: bucket_name, region), " +
			"gcp_sa_key_disable (GCP — disable SA key, params: service_account, key_name), " +
			"gcp_firewall_remove (GCP — delete firewall rule, params: firewall_rule, project), " +
			"azure_nsg_rule_remove (Azure — delete NSG rule, params: subscription_id, resource_group, nsg_name, rule_name). " +
			"Always call get_finding_context or investigate_resource FIRST to confirm the issue is real before executing.",
		InputSchema: objSchema(map[string]any{
			"connector_id": strProp("the connector ID to execute the action against"),
			"action":       strProp("the action to perform (see description for list)"),
			"params": map[string]any{
				"type":                 "object",
				"description":          "action-specific parameters (see description for each action's required params)",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"reason":         strProp("why this action is being taken (for the audit trail)"),
			"dry_run":        map[string]any{"type": "boolean", "description": "describe the change without making it; needs no approval"},
			"approval_token": strProp("grant from a different admin for exactly this connector, action and params"),
		}, "connector_id", "action", "reason"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			user, ok := auth.UserFromContext(ctx)
			if !ok || user.Role != auth.RoleAdmin {
				return nil, errForbidden
			}
			connID, _ := args["connector_id"].(string)
			action, _ := args["action"].(string)
			reason, _ := args["reason"].(string)
			dryRun, _ := args["dry_run"].(bool)
			token, _ := args["approval_token"].(string)
			rawParams, _ := args["params"].(map[string]any)
			params := make(map[string]string, len(rawParams))
			for k, v := range rawParams {
				if sv, ok := v.(string); ok {
					params[k] = sv
				}
			}
			if connID == "" || action == "" {
				return nil, errors.New("execute_action: connector_id and action are required")
			}
			if reason == "" {
				return nil, errors.New("execute_action: reason is required (audit trail)")
			}
			if !dryRun && token == "" {
				return nil, errGrantRequired
			}
			result, err := exec.Execute(ctx, executor.ExecutionRequest{
				ConnectorID:   connID,
				Action:        executor.Action(action),
				Params:        params,
				DryRun:        dryRun,
				ApprovalToken: token,
				RequireGrant:  true,
				Reason:        reason,
			})
			if errors.Is(err, executor.ErrApprovalRequired) || errors.Is(err, executor.ErrApprovalInvalid) {
				return nil, fmt.Errorf("%w: %v", errGrantRequired, err)
			}
			if err != nil {
				return nil, fmt.Errorf("execute_action: %w", err)
			}
			return map[string]any{
				"connector_id": result.ConnectorID,
				"action":       string(result.Action),
				"detail":       result.Detail,
				"dry_run":      result.DryRun,
				"reason":       reason,
				"actor":        user.Email,
			}, nil
		},
	})
}

func (h *Handler) registerLiveTools(liveAWS LiveAWSCaller, connectors ConnectorLister) {
	if liveAWS != nil {
		h.register(tool{
			Name:        "live_aws_describe",
			Annotations: annLiveRead,
			Description: "Query AWS live in real-time using a connector's credentials (admin by default; every call is audited). Supports: describe_instance (EC2), describe_security_group, describe_load_balancer (ALB/NLB: scheme, security groups, listeners with redirect actions and rules, drop_invalid_header_fields, deletion_protection), list_role_policies (IAM), list_attached_role_policies, describe_bucket (S3). Returns fresh data, not cached scan results. " +
				"The read goes to the resource's region: region if given, else the ARN's, else the region the graph holds for the asset, else the connector's home region, which the answer's live_target marks as a fallback (region_fallback). " +
				"A resource in another account than the connector's is refused (account_mismatch), not read in the wrong account. " +
				"Use for alert investigation when you need current state — e.g. 'is this SG rule still there?', 'what policies does this role currently have?'",
			InputSchema: objSchema(map[string]any{
				"connector_id": strProp("which AWS connector to use (use list_connectors if unsure)"),
				"resource":     strProp("the resource identifier: instance ID, SG ID, load balancer ARN or name, role name, bucket name, or ARN"),
				"action":       strProp("one of: " + liveDescribeActionList),
				"region":       strProp("optional AWS region to read in (like eu-west-1); by default the ARN's or the graph's region for the resource"),
			}, "connector_id", "resource", "action"),
			handler: func(ctx context.Context, args map[string]any) (any, error) {
				connectorID, _ := args["connector_id"].(string)
				resource, _ := args["resource"].(string)
				action, _ := args["action"].(string)
				region, _ := args["region"].(string)
				if connectorID == "" || resource == "" || action == "" {
					return nil, fmt.Errorf("live_aws_describe: %w: connector_id, resource, and action are required", errInvalidParams)
				}
				var call func(context.Context, string, string, string) (map[string]any, error)
				switch action {
				case "describe_instance":
					call = liveAWS.DescribeEC2Instance
				case "describe_security_group":
					call = liveAWS.DescribeSecurityGroup
				case "describe_load_balancer":
					call = liveAWS.DescribeLoadBalancer
				case "list_role_policies", "list_attached_role_policies":
					call = liveAWS.ListRolePolicies
				case "describe_bucket":
					call = liveAWS.DescribeBucket
				default:
					return nil, fmt.Errorf("live_aws_describe: %w: unknown action %q; valid: "+liveDescribeActionList, errInvalidParams, action)
				}
				if region != "" && !validLiveRegion(region) {
					return nil, fmt.Errorf("live_aws_describe: %w: region must be an AWS region name like eu-west-1", errInvalidParams)
				}
				if err := h.liveGate(ctx, "live_aws_describe", connectorID, args); err != nil {
					return nil, err
				}
				return call(ctx, connectorID, region, resource)
			},
		})

		h.register(tool{
			Name:        "get_cloudtrail_events",
			Annotations: annLiveRead,
			Description: "Get recent CloudTrail API events for a specific resource or principal (admin by default; every call is audited). Shows what AWS API calls were made by or to this resource in the last N hours, including the caller's source_ip and principal_arn. Critical for GuardDuty alert investigation — tells you what the resource DID after compromise. NOTE: CloudTrail's LookupEvents API cannot filter by source IP; to scope by attacker IP, fetch by principal here and match on the returned source_ip, or query CloudTrail Lake/Athena for a full sweep.",
			InputSchema: objSchema(map[string]any{
				"connector_id": strProp("which AWS connector to use"),
				"resource_id":  strProp("instance ID, role name, role ARN, or user ARN (NOT an IP address — CloudTrail cannot look up by IP)"),
				"hours":        intProp("lookback window in hours (default 24, 1-72)"),
				"limit":        intProp("max events to return (default 50, 1-200)"),
				"region":       strProp("optional AWS region whose CloudTrail to read (like eu-west-1); by default the ARN's or the graph's region for the resource, else the connector's home region (marked as a fallback)"),
			}, "connector_id", "resource_id"),
			handler: func(ctx context.Context, args map[string]any) (any, error) {
				connectorID, _ := args["connector_id"].(string)
				resourceID, _ := args["resource_id"].(string)
				region, _ := args["region"].(string)
				if connectorID == "" || resourceID == "" {
					return nil, fmt.Errorf("get_cloudtrail_events: %w: connector_id and resource_id are required", errInvalidParams)
				}
				if region != "" && !validLiveRegion(region) {
					return nil, fmt.Errorf("get_cloudtrail_events: %w: region must be an AWS region name like eu-west-1", errInvalidParams)
				}
				hours, err := optionalInt(args, "hours")
				if err != nil {
					return nil, fmt.Errorf("get_cloudtrail_events: %w", err)
				}
				hours = clamp(hours, defaultTrailHours, 1, maxTrailHours)
				limit, err := optionalInt(args, "limit")
				if err != nil {
					return nil, fmt.Errorf("get_cloudtrail_events: %w", err)
				}
				limit = clamp(limit, defaultTrailLimit, 1, maxTrailLimit)
				if err := h.liveGate(ctx, "get_cloudtrail_events", connectorID, args); err != nil {
					return nil, err
				}
				res, err := liveAWS.LookupCloudTrailEvents(ctx, connectorID, region, resourceID, hours, limit)
				if err != nil {
					return nil, fmt.Errorf("get_cloudtrail_events: %w", err)
				}
				return res, nil
			},
		})
	}

	if connectors != nil {
		h.register(tool{
			Name:        "list_connectors",
			Annotations: annRead,
			Description: "List every connector (any provider, enabled or disabled), as GET /api/connectors: ID, type, name, enabled flag, mode, sync status and error (beside status ok, sync_error is a partial-sync note, not a failure), " +
				"last_synced_at (the last attempt) and last_success_at (RFC 3339), stale (an enabled connector with no success in the stale window) and partially_stale. " +
				"health is the one verdict to read (ok, in_progress, partial, stale, pending, error, interrupted, disabled), the same the UI and Home's 'N/M connectors synced' count: " +
				"interrupted means a worker restart cut the last sync off: not synced, not failing, retried by the next sweep (last_success_at does not move, and a second interruption in a row is error); " +
				"ok only when an enabled connector's last sync completed, is fresh and left no note; in_progress when only a time or size budget left the last sync partial (what it read is current and the next sync reads the rest); " +
				"any other partial sync, or an ok sync_status with a sync_error or partially_stale, is partial. " +
				"scope_reads are the collection scopes (an AWS region, global services, a GitHub repository) read longest ago, oldest first, at most " + fmt.Sprint(connector.MaxListedScopeReads) +
				", with when each was last read in full; scope_reads_total counts every scope read in full, and scope_reads_unknown true means they could not be read, not that there are none. " +
				"account_id is the AWS account an enabled AWS connector reads (account_unknown true: it could not be resolved). " +
				"environment and account_environments are the operator's declaration (prod, staging or dev for the whole connector, and per account id), which the sync stamps on the connector's assets; empty when none. " +
				"Metadata only: never configuration or credentials. Open to any signed-in role, not just the live-cloud role, and not audited; " +
				"use it to find the connector_id for live_aws_describe or get_cloudtrail_events. " +
				"Not available to a credential limited to some accounts." + connectorDetailDescription + connectorCoverageDescription,
			InputSchema: objSchema(map[string]any{
				"org_connector_id": strProp("optional: an aws_org connector's id, to also return its member accounts"),
			}),
			handler: func(ctx context.Context, args map[string]any) (any, error) {
				if u, ok := auth.UserFromContext(ctx); !ok || !u.Role.Valid() {
					return nil, errForbidden
				}
				orgID, err := optionalString(args, "org_connector_id")
				if err != nil {
					return nil, fmt.Errorf("list_connectors: %w", err)
				}
				all, err := connectors.List(ctx, false)
				if err != nil {
					return nil, fmt.Errorf("list_connectors: %w", err)
				}
				result := connectorRows(ctx, connectors, all)
				h.addUncoveredClusters(ctx, result)
				if orgID != "" {
					accts, err := h.orgAccounts(ctx, orgID)
					if err != nil {
						return nil, fmt.Errorf("list_connectors: %w", err)
					}
					result["org_accounts"] = accts
				}
				return result, nil
			},
		})
	}
}

// connectorRow is a connector as list_connectors returns it: the REST row
// and, for an enabled AWS connector, the account it reads.
type connectorRow struct {
	connector.ConnectorResponse
	AccountID      string `json:"account_id,omitempty"`
	AccountUnknown bool   `json:"account_unknown,omitempty"`
}

// connectorRows shapes the connector list. The scope reads and accounts
// explain a connector; failing to read them does not hide it, and is said
// rather than shown as none.
func connectorRows(ctx context.Context, connectors ConnectorLister, all []connector.Connector) map[string]any {
	reads, readsErr := connectors.AllScopeReads(ctx)
	if readsErr != nil {
		log.FromContext(ctx).Warn().Err(readsErr).Msg("mcp: list_connectors scope reads unreadable")
	}
	byConnector, accErr := connectors.AccountsByConnector(ctx)
	if accErr != nil {
		log.FromContext(ctx).Warn().Err(accErr).Msg("mcp: list_connectors accounts unreadable")
		byConnector = nil
	}
	resp := connector.ListResponses(all, reads, readsErr)
	rows := make([]connectorRow, len(resp))
	for i, r := range resp {
		rows[i] = connectorRow{ConnectorResponse: r, AccountID: byConnector[r.ID]}
		// An enabled AWS connector reads one account: none resolved, whether
		// the lookup failed or its config names none, is unknown, not absent.
		rows[i].AccountUnknown = all[i].Type == connector.TypeAWS && all[i].Enabled && rows[i].AccountID == ""
	}
	return map[string]any{"connectors": rows, "count": len(rows)}
}
