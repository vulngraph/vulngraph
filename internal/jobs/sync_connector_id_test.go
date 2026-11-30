package jobs

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestWithConnectorIDCopiesTheConfig(t *testing.T) {
	cfg := map[string]string{"app_id": "1"}

	got := withConnectorID(cfg, "conn-1")

	require.Equal(t, map[string]string{"app_id": "1", collect.ConnectorIDConfigKey: "conn-1"}, got)
	require.Equal(t, map[string]string{"app_id": "1"}, cfg, "the connector's own config map must not gain a synthetic key")
}
