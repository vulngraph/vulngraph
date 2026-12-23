package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// metaConnectors serves connectors that carry credentials in their config.
type metaConnectors struct {
	list []connector.Connector
	err  error
	log  *reads
}

func (m metaConnectors) List(_ context.Context, enabledOnly bool) ([]connector.Connector, error) {
	m.log.add("List")
	if enabledOnly {
		return nil, errors.New("the tool must list every connector")
	}
	return m.list, m.err
}

func connectorFixtures() []connector.Connector {
	synced := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	stale := time.Now().Add(-72 * time.Hour)
	return []connector.Connector{
		{ID: "c1", Type: connector.TypeAWS, Name: "prod", Enabled: true, SyncStatus: connector.SyncOK, LastSyncedAt: &synced, LastSuccessAt: &synced,
			Config: map[string]string{"role_arn": "arn:aws:iam::111:role/x", "external_id": "SECRET-EXTERNAL-ID", "secret_access_key": "SECRET-KEY"}},
		{ID: "c2", Type: connector.TypeAWS, Name: "old", Enabled: true, SyncStatus: connector.SyncError, SyncError: "access denied",
			LastSyncedAt: &stale, LastSuccessAt: &stale, Config: map[string]string{"token": "SECRET-TOKEN"}},
		{ID: "c3", Type: connector.TypeAWS, Name: "off", Enabled: false},
	}
}

func connectorHandler(m metaConnectors) *Handler {
	return NewHandler(fakeAssets{}, fakeFindings{}, fakeFindingCtx{}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, m, nil).
		WithAudit(&fakeAuditSink{})
}

func TestListConnectors_MetadataForEveryRole(t *testing.T) {
	fixtures := connectorFixtures()
	h := connectorHandler(metaConnectors{list: fixtures, log: &reads{}})

	for name, ctx := range map[string]context.Context{"viewer": viewerCtx(), "analyst": analystCtx(), "admin": adminCtx()} {
		t.Run(name, func(t *testing.T) {
			resp := callTool(t, ctx, h, "list_connectors", nil)
			got := fencedBody(t, resp)
			require.EqualValues(t, 3, got["count"])
			rows := got["connectors"].([]any)
			first := rows[0].(map[string]any)
			require.Equal(t, "c1", first["id"])
			require.Equal(t, "prod", first["name"])
			require.Equal(t, "aws", first["type"])
			require.Equal(t, true, first["enabled"])
			require.Equal(t, fixtures[0].LastSyncedAt.Format(time.RFC3339), first["last_synced_at"], "RFC 3339")
			require.Equal(t, false, first["stale"])
			require.Equal(t, true, rows[1].(map[string]any)["stale"], "an enabled connector with no recent success is stale")
			require.Equal(t, false, rows[2].(map[string]any)["stale"], "a disabled connector is not stale")
			require.NotContains(t, rows[2].(map[string]any), "last_synced_at", "never synced is absent, not an empty string")

			text := resp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
			for _, secret := range []string{"SECRET-EXTERNAL-ID", "SECRET-KEY", "SECRET-TOKEN", "role_arn", "config"} {
				require.False(t, strings.Contains(text, secret), "connector configuration must never be returned: %s", secret)
			}
		})
	}
}

func TestListConnectors_NeedsASignedInUser(t *testing.T) {
	log := &reads{}
	h := connectorHandler(metaConnectors{list: connectorFixtures(), log: log})
	requireRPCError(t, callTool(t, context.Background(), h, "list_connectors", nil), codeForbidden)
	require.Empty(t, log.got())
}

func TestListConnectors_RefusedToAccountLimitedCallers(t *testing.T) {
	h := connectorHandler(metaConnectors{list: connectorFixtures(), log: &reads{}})
	requireRefusedWhenScoped(t, h, scopedViewer(), "list_connectors", nil)
}

func TestListConnectors_FailureIsAnError(t *testing.T) {
	h := connectorHandler(metaConnectors{err: errors.New("pg down"), log: &reads{}})
	requireToolError(t, callTool(t, viewerCtx(), h, "list_connectors", nil))
}
