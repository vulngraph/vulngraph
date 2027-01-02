package main

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs"
)

// allPools turns on the four pools values.yaml ships: production's split. A
// split needs an image that reads GRAPH_LANES, which the chart's appVersion
// may predate (TestChartPoolChecksRefuse), so these renders pin edge.
var allPools = []string{"--set", "pools.sync.enabled=true,pools.enrich.enabled=true,pools.rescore.enabled=true,pools.respond.enabled=true",
	"--set", "image.tag=edge"}

// workerDeployments returns GRAPH_LANES ("" for unset, every lane) of each
// rendered Deployment whose container runs `graph worker`.
func workerDeployments(t *testing.T, objs map[string]map[string]any) map[string]string {
	t.Helper()
	out := map[string]string{}
	for key, obj := range objs {
		if !strings.HasPrefix(key, "Deployment/") {
			continue
		}
		env, c := containerEnv(t, obj)
		if !slices.Equal(c["args"].([]any), []any{"worker"}) {
			continue
		}
		lanes, _ := env["GRAPH_LANES"].(string)
		out[strings.TrimPrefix(key, "Deployment/")] = lanes
	}
	return out
}

// Pools are off by default: the default render has no pool Deployment and the
// worker keeps every lane. values.yaml ships the four production pools.
func TestChartPoolsOffByDefault(t *testing.T) {
	pools := chartValues(t)["pools"].(map[string]any)
	want := map[string][]any{"sync": {"sync"}, "enrich": {"enrich"}, "rescore": {"reenrich_bulk"}, "respond": {"respond"}}
	require.Len(t, pools, len(want))
	for name, lanes := range want {
		pool := pools[name].(map[string]any)
		require.Equal(t, false, pool["enabled"], name)
		require.Equal(t, lanes, pool["lanes"], name)
	}
	require.Equal(t, map[string]string{"graph-worker": ""}, workerDeployments(t, renderedObjects(t, helmRender(t))))
}

// Production's split: the engine replicas hold the graph, each pool runs its
// own lanes and reads the graph over the RPC, and the worker keeps control.
func TestChartPools(t *testing.T) {
	objs := renderedObjects(t, helmRender(t, append(slices.Clone(allPools), "--set", "engine.enabled=true", "--set", "networkPolicy.enabled=true")...))
	require.Equal(t, map[string]string{
		"graph-engine":         "engine",
		"graph-worker":         "control",
		"graph-worker-sync":    "sync",
		"graph-worker-enrich":  "enrich",
		"graph-worker-rescore": "reenrich_bulk",
		"graph-worker-respond": "respond",
	}, workerDeployments(t, objs))

	for _, name := range []string{"sync", "enrich", "rescore", "respond"} {
		deploy := objs["Deployment/graph-worker-"+name]
		env, c := containerEnv(t, deploy)
		require.NotContains(t, env, "GRAPH_RPC_PORT", "%s holds no graph", name)
		require.Equal(t, "http://graph-engine-internal:8090", env["GRAPH_RPC_URL"], name)
		require.NotContains(t, c, "readinessProbe", name)
		require.Contains(t, objs, "NetworkPolicy/graph-worker-"+name)
		pod := deploy["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		if name == "sync" {
			require.NotContains(t, pod, "automountServiceAccountToken", "a sync runs the Kubernetes collector")
		} else {
			require.Equal(t, false, pod["automountServiceAccountToken"], "%s calls no Kubernetes API", name)
		}
	}

	affinity := func(name string) map[string]any {
		spec := objs["Deployment/graph-worker-"+name]["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
		a, _ := spec["affinity"].(map[string]any)
		return a
	}
	require.Nil(t, affinity("sync"), "spot: allow sets no rule")
	required := affinity("respond")["nodeAffinity"].(map[string]any)["requiredDuringSchedulingIgnoredDuringExecution"].(map[string]any)
	term := required["nodeSelectorTerms"].([]any)[0].(map[string]any)["matchExpressions"].([]any)[0].(map[string]any)
	require.Equal(t, "NotIn", term["operator"])
	preferred := affinity("rescore")["nodeAffinity"].(map[string]any)["preferredDuringSchedulingIgnoredDuringExecution"].([]any)[0].(map[string]any)
	term = preferred["preference"].(map[string]any)["matchExpressions"].([]any)[0].(map[string]any)
	require.Equal(t, "In", term["operator"])
	require.Equal(t, []any{"true"}, term["values"])

	// The pools reach the engine's RPC and the bundled datastores.
	engineFrom := objs["NetworkPolicy/graph-engine"]["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["from"].([]any)
	require.Len(t, engineFrom, 6, "serve, the worker and the four pools")
	pgFrom := objs["NetworkPolicy/graph-postgres"]["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["from"].([]any)
	components := pgFrom[0].(map[string]any)["podSelector"].(map[string]any)["matchExpressions"].([]any)[1].(map[string]any)["values"]
	require.ElementsMatch(t, []any{"serve", "worker", "engine", "worker-sync", "worker-enrich", "worker-rescore", "worker-respond"}, components)
}

// Every queue has a consumer and exactly one Deployment is a River leader
// candidate (holds control), for each layout, by the binary's own lane parser.
func TestChartPoolLanesCoverEveryQueue(t *testing.T) {
	all, err := jobs.ParseLanes("")
	require.NoError(t, err)
	for name, args := range map[string][]string{
		"default":            nil,
		"engine":             {"--set", "engine.enabled=true"},
		"sync pool":          {"--set", "pools.sync.enabled=true"},
		"pools, no engine":   allPools,
		"pools and engine":   append(slices.Clone(allPools), "--set", "engine.enabled=true"),
		"control in a pool":  {"--set", "engine.enabled=true", "--set", "worker.enabled=false", "--set", "pools.all.enabled=true", "--set", "pools.all.lanes={control,sync,enrich,respond,reenrich_bulk}"},
		"two presets a pool": {"--set", "pools.sync.enabled=true", "--set", "pools.sync.lanes={sync,reenrich_bulk}"},
	} {
		args = append(slices.Clone(args), "--set", "image.tag=edge")
		t.Run(name, func(t *testing.T) {
			consumed := map[string]bool{}
			leaders := 0
			for deploy, setting := range workerDeployments(t, renderedObjects(t, helmRender(t, args...))) {
				lanes, err := jobs.ParseLanes(setting)
				require.NoError(t, err, deploy)
				for _, q := range lanes.Queues() {
					consumed[q] = true
				}
				if lanes.Electable() {
					leaders++
				}
			}
			require.Equal(t, all.Queues(), slices.Sorted(maps.Keys(consumed)), "every queue needs a consumer")
			require.Equal(t, 1, leaders, "control runs in exactly one Deployment")
		})
	}
}

// A layout that leaves a lane without a consumer, puts control in two places,
// or pins an image that predates the lanes does not render.
func TestChartPoolChecksRefuse(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"control twice", []string{"--set", "pools.a.enabled=true,pools.a.lanes={control},pools.b.enabled=true,pools.b.lanes={control}"},
			"control is claimed by pools.a and pools.b"},
		{"no consumer", []string{"--set", "pools.sync.enabled=true", "--set", "worker.enabled=false"},
			"no Deployment consumes the lanes control, engine, enrich, respond, reenrich_bulk"},
		{"worker left empty", []string{"--set", "engine.enabled=true", "--set", "pools.all.enabled=true", "--set", "pools.all.lanes={control,sync,enrich,respond,reenrich_bulk}"},
			"set worker.enabled=false"},
		{"graph lane", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.lanes={engine}"}, "names the engine lane"},
		{"unknown lane", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.lanes={feeds}"}, `names the lane "feeds"`},
		{"advisories alone", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.lanes={advisories}"}, `names the lane "advisories"`},
		{"pinned old image", []string{"--set", "pools.rescore.enabled=true", "--set", "image.tag=v0.1.7"}, "predates the reenrich_bulk lane"},
		{"pinned old image, engine", []string{"--set", "engine.enabled=true", "--set", "image.tag=0.1.6"}, "predates the reenrich_bulk lane"},
		{"lanes in extraEnv", []string{"--set", "pools.sync.enabled=true", "--set", "extraEnv[0].name=GRAPH_LANES,extraEnv[0].value=all"},
			"extraEnv sets GRAPH_LANES"},
		{"lanes in pool env", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.env[0].name=GRAPH_LANES,pools.sync.env[0].value=all"},
			"pools.sync.env sets GRAPH_LANES"},
		{"bad spot", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.spot=maybe"}, "pools.sync.spot must be"},
		{"bad name", []string{"--set", "pools.Sync.enabled=true", "--set", "pools.Sync.lanes={sync}"}, "a pool name is"},
		{"no pods", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.replicas=0"}, "pools.sync.replicas is 0"},
		{"one preset in two pools", []string{"--set", "pools.sync.enabled=true", "--set", "pools.bulk.enabled=true",
			"--set", "pools.bulk.lanes={sync,reenrich_bulk}", "--set", "pools.bulk.spot=allow"}, "pools.bulk and pools.sync both take sync with spot: allow"},
		{"a lane twice in a pool", []string{"--set", "pools.sync.enabled=true", "--set", "pools.sync.lanes={sync,sync}"},
			"pools.sync.lanes names a lane twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Contains(t, helmRenderFails(t, tc.args...), tc.want)
		})
	}
	// An on-demand and a spot pool of one preset render: Helm's stand-in for an on-demand base.
	objs := renderedObjects(t, helmRender(t, "--set", "image.tag=edge", "--set", "pools.sync.enabled=true,pools.sync.spot=avoid",
		"--set", "pools.syncspot.enabled=true,pools.syncspot.spot=prefer", "--set", "pools.syncspot.lanes={sync}"))
	require.Equal(t, "sync", workerDeployments(t, objs)["graph-worker-syncspot"])
	// A release at or after the lanes, and a non-release tag, render.
	helmRender(t, append(slices.Clone(allPools), "--set", "image.tag=0.1.8")...)
	helmRender(t, allPools...)
	// The released chart's default appVersion supports the lanes too.
	helmRender(t, "--set", "pools.sync.enabled=true")
}
