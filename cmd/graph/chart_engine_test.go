package main

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// renderedObjects maps "Kind/name" to each object helm rendered.
func renderedObjects(t *testing.T, rendered string) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	decoder := yaml.NewDecoder(strings.NewReader(rendered))
	for {
		var doc map[string]any
		err := decoder.Decode(&doc)
		if err == io.EOF {
			return out
		}
		require.NoError(t, err)
		if doc == nil {
			continue
		}
		meta := doc["metadata"].(map[string]any)
		out[doc["kind"].(string)+"/"+meta["name"].(string)] = doc
	}
}

// containerEnv returns a Deployment's first container's env as name → value.
func containerEnv(t *testing.T, deploy map[string]any) (map[string]any, map[string]any) {
	t.Helper()
	spec := deploy["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	c := spec["containers"].([]any)[0].(map[string]any)
	env := map[string]any{}
	for _, e := range c["env"].([]any) {
		m := e.(map[string]any)
		env[m["name"].(string)] = m["value"]
	}
	return env, c
}

func selectorComponent(svc map[string]any) any {
	return svc["spec"].(map[string]any)["selector"].(map[string]any)["app.kubernetes.io/component"]
}

// The engine Deployment is off by default, and the default chart keeps the
// worker as the graph's one holder.
func TestChartEngineReplicasOffByDefault(t *testing.T) {
	objs := renderedObjects(t, helmRender(t))
	require.NotContains(t, objs, "Deployment/graph-engine")
	require.Contains(t, objs, "PersistentVolumeClaim/graph-engine")
	env, c := containerEnv(t, objs["Deployment/graph-worker"])
	require.Equal(t, "8090", env["GRAPH_RPC_PORT"])
	require.NotContains(t, env, "GRAPH_LANES")
	require.Contains(t, c, "readinessProbe")
	require.Equal(t, "worker", selectorComponent(objs["Service/graph-engine-internal"]))
}

// engine.enabled moves the graph to replicas that each hold it: readiness
// gated on a built graph, a surge-first rollout, spread across zones; the
// services route to them, and the worker reads the graph over the RPC.
func TestChartEngineReplicas(t *testing.T) {
	objs := renderedObjects(t, helmRender(t, "--set", "engine.enabled=true", "--set", "worker.replicas=2", "--set", "image.tag=edge",
		"--set", "networkPolicy.enabled=true"))
	engine := objs["Deployment/graph-engine"]
	require.NotNil(t, engine)
	spec := engine["spec"].(map[string]any)
	require.EqualValues(t, 2, spec["replicas"])
	rolling := spec["strategy"].(map[string]any)["rollingUpdate"].(map[string]any)
	require.EqualValues(t, 1, rolling["maxSurge"])
	require.EqualValues(t, 0, rolling["maxUnavailable"])
	pod := spec["template"].(map[string]any)["spec"].(map[string]any)
	require.NotEmpty(t, pod["topologySpreadConstraints"])

	env, c := containerEnv(t, engine)
	require.Equal(t, "engine", env["GRAPH_LANES"])
	require.Equal(t, "8090", env["GRAPH_RPC_PORT"])
	require.Equal(t, "/tmp/graph/snapshot.gz", env["GRAPH_SNAPSHOT_PATH"])
	probe := c["readinessProbe"].(map[string]any)["exec"].(map[string]any)["command"]
	require.Equal(t, []any{"/graph", "healthcheck", "worker"}, probe)

	workerEnv, worker := containerEnv(t, objs["Deployment/graph-worker"])
	require.NotContains(t, workerEnv, "GRAPH_RPC_PORT", "the worker no longer holds a graph")
	require.Equal(t, "control,sync,enrich,respond,reenrich_bulk", workerEnv["GRAPH_LANES"])
	require.Equal(t, "http://graph-engine-internal:8090", workerEnv["GRAPH_RPC_URL"])
	require.NotContains(t, worker, "readinessProbe")
	require.NotContains(t, objs, "PersistentVolumeClaim/graph-engine", "no replica can share a ReadWriteOnce claim")

	require.Equal(t, "engine", selectorComponent(objs["Service/graph-engine-internal"]))
	require.Equal(t, "engine", selectorComponent(objs["Service/graph-engine-status"]))
	require.Contains(t, objs, "NetworkPolicy/graph-engine")
}

func TestChartEngineReplicasNeedTheGraphEngine(t *testing.T) {
	out := helmRenderFails(t, "--set", "engine.enabled=true", "--set", "graphEngine.enabled=false")
	require.Contains(t, out, "engine.enabled needs graphEngine.enabled")
}
