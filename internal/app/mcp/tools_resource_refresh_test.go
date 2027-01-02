package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
)

type refreshAssets struct {
	fakeAssets
	row asset.Asset
}

func (a refreshAssets) GetInventory(context.Context, string) (asset.Asset, error) { return a.row, nil }

type refreshConnector struct{ c connector.Connector }

func (c refreshConnector) Get(context.Context, string) (connector.Connector, error) { return c.c, nil }

type refreshStub struct {
	requested []string
	statusID  int64
}

func (q *refreshStub) RequestGroupRefresh(_ context.Context, id, account, region, group string) (int64, error) {
	q.requested = []string{id, account, region, group}
	return 42, nil
}
func (q *refreshStub) RequestConnectorRefresh(_ context.Context, id string) (int64, error) {
	q.requested = []string{id}
	return 43, nil
}
func (q *refreshStub) GroupRefreshStatus(_ context.Context, id int64) (string, string, error) {
	q.statusID = id
	return "worker_graph", "worker_graph_ready", nil
}

func TestAgentRefreshAuthorizesAndUsesInventoryIdentity(t *testing.T) {
	c := refreshConnector{connector.Connector{ID: "c", Enabled: true, Type: connector.TypeAWS, Config: map[string]string{"region": "us-east-1"}}}
	a := refreshAssets{row: asset.Asset{ID: "sg-12345678", Type: "security_group", Provider: asset.ProviderAWS, AccountID: "000000000001", Region: "us-east-1", Metadata: map[string]string{"prov_connector_id": "c"}}}
	q := new(refreshStub)
	audit := new(fakeAuditSink)
	h := newHandler().WithAudit(audit).WithResourceRefresh(q, a, c, unlimited{})
	call := toolCall(t, "request_security_group_refresh", map[string]any{"connector_id": "c", "resource_id": a.row.ID})
	require.NotNil(t, rpcCtx(t, analystCtx(), h, call).Error)
	require.Empty(t, q.requested)
	require.Empty(t, audit.events)
	audit.err = errors.New("audit unavailable")
	requireToolError(t, rpcCtx(t, adminCtx(), h, call))
	require.Empty(t, q.requested)
	audit.err = nil
	a.row.Metadata["prov_connector_id"] = "other"
	requireToolError(t, rpcCtx(t, adminCtx(), h, call))
	require.Empty(t, q.requested)
	a.row.Metadata["prov_connector_id"] = "c"
	result := rpcCtx(t, adminCtx(), h, call)
	require.Nil(t, result.Error)
	require.Contains(t, result.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"], `"refresh_id":"42"`)
	require.Equal(t, []string{"c", "000000000001", "us-east-1", "sg-12345678"}, q.requested)
	require.Equal(t, "mcp.request_security_group_refresh", audit.events[len(audit.events)-1].Action)
	status := toolCall(t, "get_resource_refresh_status", map[string]any{"refresh_id": "42"})
	require.NotNil(t, rpcCtx(t, viewerCtx(), h, status).Error)
	require.Zero(t, q.statusID)
	require.Nil(t, rpcCtx(t, adminCtx(), h, status).Error)
	require.EqualValues(t, 42, q.statusID)
}

func TestRefreshAuditNamesTheAPIKeyAndAgent(t *testing.T) {
	audit := new(fakeAuditSink)
	h := newHandler().WithAudit(audit).WithResourceRefresh(new(refreshStub), refreshAssets{}, refreshConnector{connector.Connector{ID: "scope", Enabled: true, Type: connector.TypeAWS}}, unlimited{})
	ctx := auth.ContextWithAPIKey(adminCtx(), auth.APIKeyRecord{ID: "key-1", AgentIdentityID: "agent-1"})
	require.Nil(t, rpcCtx(t, ctx, h, toolCall(t, "request_connector_refresh", map[string]any{"connector_id": "scope"})).Error)
	require.NotEmpty(t, audit.events)
	var d map[string]any
	require.NoError(t, json.Unmarshal([]byte(audit.events[len(audit.events)-1].Details), &d))
	require.Equal(t, "key-1", d["api_key_id"])
	require.Equal(t, "agent-1", d["agent_identity_id"])
}

func TestConnectorRefreshCoverageAndAuthorization(t *testing.T) {
	for _, kind := range []connector.Type{connector.TypeAWS, connector.TypeGCP, connector.TypeAzure, connector.TypeOCI, connector.TypeKubernetes, connector.TypeCloudflare, connector.TypeAWSOrg, connector.TypeGCPOrg, connector.TypeAzureTenant, connector.TypeDemo} {
		t.Run(string(kind), func(t *testing.T) {
			q := new(refreshStub)
			audit := new(fakeAuditSink)
			h := newHandler().WithAudit(audit).WithResourceRefresh(q, refreshAssets{}, refreshConnector{connector.Connector{ID: "scope", Enabled: true, Type: kind}}, unlimited{})
			call := toolCall(t, "request_connector_refresh", map[string]any{"connector_id": "scope"})
			require.NotNil(t, rpcCtx(t, analystCtx(), h, call).Error)
			result := rpcCtx(t, adminCtx(), h, call)
			if kind.IsOrg() || kind == connector.TypeDemo {
				require.NotNil(t, result.Error)
				require.Empty(t, q.requested)
				return
			}
			require.Nil(t, result.Error)
			require.Equal(t, []string{"scope"}, q.requested)
			require.Len(t, audit.events, 1)
		})
	}
}
