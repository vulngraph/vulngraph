package main

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestWorkerStatusServiceIncludesUnreadyWithoutChangingQueryService(t *testing.T) {
	rendered := helmRender(t, "--set", "ladybug.enabled=true")
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	services := map[string]map[string]any{}
	for {
		var doc map[string]any
		err := decoder.Decode(&doc)
		if err == io.EOF {
			break
		}
		require.NoError(t, err)
		if doc["kind"] != "Service" {
			continue
		}
		meta := doc["metadata"].(map[string]any)
		services[meta["name"].(string)] = doc["spec"].(map[string]any)
	}
	status := services["graph-ladybug-status"]
	query := services["graph-ladybug-internal"]
	require.NotNil(t, status)
	require.NotNil(t, query)
	require.Equal(t, true, status["publishNotReadyAddresses"])
	require.NotEqual(t, true, query["publishNotReadyAddresses"])
	require.Equal(t, query["selector"], status["selector"])
	require.Contains(t, rendered, "value: http://graph-ladybug-status:8090")
	require.Contains(t, rendered, "value: http://graph-ladybug-internal:8090")
	require.Contains(t, rendered, `exec: { command: ["/graph", "healthcheck", "worker"] }`)
	require.Contains(t, rendered, "name: LADYBUG_RPC_SECRET")
}
