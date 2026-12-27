package main

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/jobs"
)

// controlGauges are the registerMetricsSources gauges (cmd/graph/worker_metrics.go):
// database reads that every graph worker process reports with the same value,
// so an alert reads them from the one process holding control.
var controlGauges = map[string]bool{
	"graph_asset_total": true, "graph_asset_stale": true, "graph_connector_coverage_seen": true,
	"graph_connector_coverage_configured": true, "graph_findings_unenriched": true,
	"graph_findings_must_fix_class": true, "graph_check_junk_rate": true, "graph_check_resolutions": true,
	"graph_check_quality_measurable": true, "graph_finding_age_preserved": true, "graph_finding_age_missing": true,
	"graph_finding_age_oldest_seconds": true, "graph_osv_scan_total_packages": true, "graph_osv_scan_never_scanned": true,
	"graph_osv_scan_oldest_scanned_timestamp_seconds": true, "graph_image_scan_tracked_digests": true,
	"graph_image_scan_never_scanned": true, "graph_image_scan_covered_recent": true,
	"graph_image_scan_oldest_scanned_timestamp_seconds": true, "graph_source_last_activity_timestamp_seconds": true,
}

// emitters derives, from the rendered Deployments, which components emit each
// class of worker metric: every graph worker process, the graph holders
// (GRAPH_RPC_PORT set) and the control holder (a leader candidate).
func emitters(t *testing.T, objs map[string]map[string]any) (workers, holders, control []string) {
	t.Helper()
	for key, obj := range objs {
		if !strings.HasPrefix(key, "Deployment/") {
			continue
		}
		env, c := containerEnv(t, obj)
		if !slices.Equal(c["args"].([]any), []any{"worker"}) {
			continue
		}
		labels := obj["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["labels"].(map[string]any)
		component := labels["app.kubernetes.io/component"].(string)
		workers = append(workers, component)
		if env["GRAPH_RPC_PORT"] != nil {
			holders = append(holders, component)
		}
		setting, _ := env["GRAPH_LANES"].(string)
		lanes, err := jobs.ParseLanes(setting)
		require.NoError(t, err)
		if lanes.Electable() {
			control = append(control, component)
		}
	}
	slices.Sort(workers)
	slices.Sort(holders)
	slices.Sort(control)
	return workers, holders, control
}

// Every alert on a worker-side metric selects exactly the components that emit
// it in the rendered layout: graph_engine_* the graph holders, the shared
// database gauges the control holder, every other series every graph worker
// process (a pool runs its lane's jobs, so a feed refresh or an enrich check is
// stamped where it ran). An alert that selects only the worker would fire
// falsely, or never, once a pool or the engine Deployment takes that work.
func TestChartAlertSelectorsMatchTheEmitters(t *testing.T) {
	selector := regexp.MustCompile(`(graph_[a-z0-9_]+)\{[^}]*?component(=~?)"([^"]*)"`)
	for name, args := range map[string][]string{
		"default":          nil,
		"engine":           {"--set", "engine.enabled=true"},
		"pools":            allPools,
		"pools and engine": {"--set", "engine.enabled=true"},
		"control in a pool": {"--set", "engine.enabled=true", "--set", "worker.enabled=false", "--set", "pools.all.enabled=true",
			"--set", "pools.all.lanes={control,sync,enrich,respond,reenrich_bulk}"},
	} {
		if name == "pools and engine" {
			args = append(slices.Clone(allPools), args...)
		}
		args = append(slices.Clone(args), "--set", "image.tag=edge", "--set", "alerts.enabled=true")
		t.Run(name, func(t *testing.T) {
			objs := renderedObjects(t, helmRender(t, args...))
			workers, holders, control := emitters(t, objs)
			require.Len(t, control, 1)
			rule := objs["VMRule/"+releaseAlertRuleName(objs)]
			require.NotNil(t, rule)
			rendered := strings.Join(ruleExprs(rule), "\n")
			require.NotContains(t, rendered, "__", "an unreplaced component token")
			seen := 0
			for _, m := range selector.FindAllStringSubmatch(rendered, -1) {
				metric, op, value := m[1], m[2], m[3]
				pattern := regexp.MustCompile("^(?:" + value + ")$")
				if op == "=" {
					pattern = regexp.MustCompile("^" + regexp.QuoteMeta(value) + "$")
				}
				if value == "serve" || value == "scanner" {
					continue
				}
				var matched []string
				for _, c := range workers {
					if pattern.MatchString(c) {
						matched = append(matched, c)
					}
				}
				want := workers
				switch {
				case strings.HasPrefix(metric, "graph_engine_"):
					want = holders
				case controlGauges[metric]:
					want = control
				}
				require.Equal(t, want, matched, "%s selects component%s%q", metric, op, value)
				seen++
			}
			require.Greater(t, seen, 50, "the worker-side alert selectors were found")
		})
	}
}

func releaseAlertRuleName(objs map[string]map[string]any) string {
	for _, k := range slices.Sorted(maps.Keys(objs)) {
		if name, ok := strings.CutPrefix(k, "VMRule/"); ok {
			return name
		}
	}
	return ""
}

func ruleExprs(rule map[string]any) []string {
	var out []string
	for _, g := range rule["spec"].(map[string]any)["groups"].([]any) {
		for _, r := range g.(map[string]any)["rules"].([]any) {
			if e, ok := r.(map[string]any)["expr"].(string); ok {
				out = append(out, e)
			}
		}
	}
	return out
}
