package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/executor"
)

type groupRefreshQueue interface {
	RequestGroupRefresh(context.Context, string, string, string, string) (int64, error)
	GroupRefreshStatus(context.Context, int64) (string, string, error)
}

type groupConnectorReader interface {
	Get(context.Context, string) (connector.Connector, error)
}

// WithResourceRefresh registers the admin-only request and its progress lookup.
func (h *Handler) WithResourceRefresh(q groupRefreshQueue, assets AssetReader, connectors groupConnectorReader, limiter Limiter) *Handler {
	h.setLimiter(limitResourceRefresh, limiter)
	h.register(tool{
		limit:       limitResourceRefresh,
		Name:        "request_security_group_refresh",
		Description: "Request an audited AWS reread of one inventoried EC2 security group in the connector home region. Requires admin. Use after a discrepancy; poll get_resource_refresh_status with the returned ID. Never submit replacement rules.",
		InputSchema: objSchema(map[string]any{"connector_id": strProp("AWS account connector ID"), "resource_id": strProp("EC2 security group ID")}, "connector_id", "resource_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			u, ok := auth.UserFromContext(ctx)
			if !ok || u.Role != auth.RoleAdmin || inventoryKeyOnly(ctx) {
				return nil, errForbidden
			}
			id, _ := args["connector_id"].(string)
			group, _ := args["resource_id"].(string)
			if id == "" || group == "" {
				return nil, fmt.Errorf("%w: connector_id and resource_id required", errInvalidParams)
			}
			c, err := connectors.Get(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("read connector: %w", err)
			}
			if c.ID != id || !c.Enabled || c.Type != connector.TypeAWS {
				return nil, errors.New("requires an enabled AWS account connector")
			}
			a, err := assets.Get(ctx, group)
			if err != nil {
				return nil, fmt.Errorf("read inventory baseline: %w", err)
			}
			if a.ID != group || a.Type != "security_group" || a.Provider != asset.ProviderAWS || a.Metadata["prov_connector_id"] != c.ID || a.Region == "" || a.Region != c.Config["region"] {
				return nil, errors.New("resource lacks a matching security group baseline in the connector home region")
			}
			if h.audit == nil {
				return nil, errors.New("resource refresh audit unavailable")
			}
			details, err := json.Marshal(map[string]string{"resource_id": group, "actor_user_id": u.ID})
			if err != nil {
				return nil, err
			}
			actor := u.Email
			if actor == "" {
				actor = executor.AuditActorUnknown
			}
			if err = h.audit.RecordAudit(ctx, executor.AuditEvent{TS: time.Now().UTC(), Actor: actor, Action: "mcp.request_security_group_refresh", TargetType: executor.AuditTargetConnector, TargetID: id, Details: string(details)}); err != nil {
				return nil, fmt.Errorf("audit refresh request: %w", err)
			}
			job, err := q.RequestGroupRefresh(ctx, id, a.AccountID, a.Region, group)
			if err != nil {
				return nil, err
			}
			if job == 0 {
				return map[string]string{"state": "busy", "next": "retry to request a new observation"}, nil
			}
			return map[string]string{"state": "accepted", "refresh_id": strconv.FormatInt(job, 10)}, nil
		}})
	h.register(tool{
		Name:        "get_resource_refresh_status",
		Description: "Get the durable progress of an admin-requested security group refresh. worker_graph_ready confirms worker graph sync after partial correlation; serving replicas may lag.",
		InputSchema: objSchema(map[string]any{"refresh_id": strProp("ID returned by request_security_group_refresh")}, "refresh_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			u, ok := auth.UserFromContext(ctx)
			if !ok || u.Role != auth.RoleAdmin || inventoryKeyOnly(ctx) {
				return nil, errForbidden
			}
			raw, _ := args["refresh_id"].(string)
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				return nil, fmt.Errorf("%w: invalid refresh_id", errInvalidParams)
			}
			stage, state, err := q.GroupRefreshStatus(ctx, id)
			if err != nil {
				return nil, err
			}
			return map[string]string{"refresh_id": raw, "stage": stage, "state": state}, nil
		}})
	return h
}
