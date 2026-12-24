package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/executor"
)

type groupRefreshQueue interface {
	RequestConnectorRefresh(context.Context, string) (int64, error)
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
		Annotations: annExternalWrite,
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
			a, err := assets.GetInventory(ctx, group)
			if err != nil {
				return nil, fmt.Errorf("read inventory baseline: %w", err)
			}
			if a.ID != group || a.Type != "security_group" || a.Provider != asset.ProviderAWS || a.Metadata["prov_connector_id"] != c.ID || a.Region == "" || a.Region != c.Config["region"] {
				return nil, errors.New("resource lacks a matching security group baseline in the connector home region")
			}
			if err := h.auditRefresh(ctx, u, "request_security_group_refresh", id, group); err != nil {
				return nil, err
			}
			job, err := q.RequestGroupRefresh(ctx, id, a.AccountID, a.Region, group)
			if err != nil {
				return nil, err
			}
			return refreshReceipt(job), nil
		}})
	h.register(tool{
		limit:       limitResourceRefresh,
		Name:        "request_connector_refresh",
		Annotations: annExternalWrite,
		Description: "Request an audited full inventory of one enabled cloud or Kubernetes connector, followed by estate-wide correlation and worker graph sync. Use for GCP firewall precedence, Azure NSG attachments, OCI compartment inventory, Cloudflare DNS or other discrepancies that need surrounding resources. Requires admin.",
		InputSchema: objSchema(map[string]any{"connector_id": strProp("Inventory connector ID")}, "connector_id"),
		handler: func(ctx context.Context, args map[string]any) (any, error) {
			u, ok := auth.UserFromContext(ctx)
			if !ok || u.Role != auth.RoleAdmin || inventoryKeyOnly(ctx) {
				return nil, errForbidden
			}
			id, _ := args["connector_id"].(string)
			if id == "" {
				return nil, fmt.Errorf("%w: connector_id required", errInvalidParams)
			}
			c, err := connectors.Get(ctx, id)
			if err != nil {
				return nil, fmt.Errorf("read connector: %w", err)
			}
			if c.ID != id || !c.Enabled {
				return nil, fmt.Errorf("%w: requires an enabled connector", errInvalidParams)
			}
			switch c.Type {
			case connector.TypeAWS, connector.TypeGCP, connector.TypeAzure, connector.TypeOCI, connector.TypeCloudflare, connector.TypeKubernetes:
			default:
				return nil, fmt.Errorf("%w: unsupported cloud inventory connector", errInvalidParams)
			}
			if err := h.auditRefresh(ctx, u, "request_connector_refresh", id, ""); err != nil {
				return nil, err
			}
			job, err := q.RequestConnectorRefresh(ctx, id)
			if err != nil {
				return nil, err
			}
			return refreshReceipt(job), nil
		},
	})
	h.register(tool{
		Name:        "get_resource_refresh_status",
		Annotations: annRead,
		Description: "Get the durable progress of an admin-requested resource or connector refresh. worker_graph_ready confirms worker graph sync after correlation; serving replicas may lag.",
		InputSchema: objSchema(map[string]any{"refresh_id": strProp("ID returned by the refresh request")}, "refresh_id"),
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

func refreshReceipt(job int64) map[string]string {
	if job == 0 {
		return map[string]string{"state": "busy", "next": "retry to request a tracked observation"}
	}
	return map[string]string{"state": "accepted", "refresh_id": strconv.FormatInt(job, 10)}
}

func (h *Handler) auditRefresh(ctx context.Context, u auth.User, tool, id, group string) error {
	if h.audit == nil {
		return errors.New("resource refresh audit unavailable")
	}
	args := map[string]any{"actor_user_id": u.ID}
	if group != "" {
		args["resource_id"] = group
	}
	maps.Copy(args, auth.CredentialAuditDetails(ctx))
	details, err := json.Marshal(args)
	if err != nil {
		return err
	}
	actor := u.Email
	if actor == "" {
		actor = executor.AuditActorUnknown
	}
	if err := h.audit.RecordAudit(ctx, executor.AuditEvent{TS: time.Now().UTC(), Actor: actor, Action: "mcp." + tool, TargetType: executor.AuditTargetConnector, TargetID: id, Details: string(details)}); err != nil {
		return fmt.Errorf("audit refresh request: %w", err)
	}
	return nil
}
