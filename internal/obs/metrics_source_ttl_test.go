package obs

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/require"
)

// corpusSourceMetrics names the series each whole-table source feeds, so the
// alert rules reading them can be checked against its refresh interval.
var corpusSourceMetrics = map[string][]string{
	"asset_staleness":    {"graph_asset_total", "graph_asset_stale"},
	"connector_coverage": {"graph_connector_coverage_seen", "graph_connector_coverage_configured"},
	"unenriched":         {"graph_findings_unenriched"},
	"unclassified":       {"graph_findings_must_fix_class"},
	"check_quality":      {"graph_check_junk_rate", "graph_check_quality_measurable", "graph_check_resolutions"},
	"source_activity":    {"graph_source_last_activity_timestamp_seconds"},
	"osv_scan_staleness": {"graph_osv_scan_total_packages", "graph_osv_scan_never_scanned", "graph_osv_scan_oldest_scanned_timestamp_seconds"},
	"finding_age":        {"graph_finding_age_preserved", "graph_finding_age_missing", "graph_finding_age_oldest_seconds"},
}

// productionCollector is a collector with RegisterSources' ttls and a
// controllable clock.
func productionCollector(now *time.Time, s Sources) *liveCollector {
	return &liveCollector{s: s, ttl: sourceTTL, ttls: sourceTTLs, now: func() time.Time { return *now }}
}

// A whole-table aggregate is read once per corpusSourceTTL while a cheap source
// on the same collector keeps its one-minute refresh, and the age gauge shows
// how old the served aggregate is.
func TestCorpusSourcesRefreshOnTheirOwnInterval(t *testing.T) {
	var corpusCalls, cheapCalls int
	now := time.Unix(1_720_000_000, 0)
	c := productionCollector(&now, Sources{
		Unenriched: func(context.Context) []UnenrichedStat {
			corpusCalls++
			return []UnenrichedStat{{Severity: "critical", N: 7}}
		},
		QueueDepth: func(context.Context) []QueueStat {
			cheapCalls++
			return []QueueStat{{Queue: "enrich", State: "available", N: 1}}
		},
	})
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)

	scrapes := int(corpusSourceTTL / sourceTTL)
	for i := range scrapes {
		require.Equal(t, 1, testutil.CollectAndCount(reg, "graph_findings_unenriched"),
			"the cached aggregate must be re-emitted on every scrape, or the series gaps")
		require.InDelta(t, (time.Duration(i) * sourceTTL).Seconds(),
			gaugeFor(t, reg, "graph_metrics_source_age_seconds", "unenriched"), 0.001,
			"the age gauge must state how old the served aggregate is")
		now = now.Add(sourceTTL)
	}
	require.Equal(t, 1, corpusCalls, "one full-table read per corpusSourceTTL, not one per minute")
	// Each CollectAndCount/gaugeFor is a scrape; the cheap source refreshed once
	// per elapsed sourceTTL regardless.
	require.Equal(t, scrapes, cheapCalls, "a cheap source keeps its one-minute refresh")

	require.Equal(t, 1, testutil.CollectAndCount(reg, "graph_findings_unenriched"))
	require.Equal(t, 2, corpusCalls, "past its interval the aggregate refreshes, so the gauge cannot freeze")
	require.Equal(t, 0.0, gaugeFor(t, reg, "graph_metrics_source_age_seconds", "unenriched"))
}

// A longer interval must not slow failure recovery: a refresh that failed is
// retried on the very next scrape, not one interval later.
func TestFailedCorpusSourceRetriesOnTheNextScrape(t *testing.T) {
	healthy := true
	var calls int
	now := time.Unix(1_720_000_000, 0)
	c := productionCollector(&now, Sources{Unenriched: func(context.Context) []UnenrichedStat {
		calls++
		if !healthy {
			return nil
		}
		return []UnenrichedStat{{Severity: "critical", N: 7}}
	}})
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	testutil.CollectAndCount(reg, "graph_findings_unenriched")

	healthy = false
	now = now.Add(corpusSourceTTL)
	require.Equal(t, 1, testutil.CollectAndCount(reg, "graph_findings_unenriched"))
	require.Equal(t, 0.0, gaugeFor(t, reg, "graph_metrics_source_up", "unenriched"))
	failedAt := calls

	healthy = true
	now = now.Add(15 * time.Second)
	testutil.CollectAndCount(reg, "graph_findings_unenriched")
	require.Equal(t, failedAt+1, calls, "the scrape after a failed refresh must retry it")
	require.Equal(t, 1.0, gaugeFor(t, reg, "graph_metrics_source_up", "unenriched"))
}

// An override keyed by a name no readSource call uses would silently fall back
// to sourceTTL, and a metric missing from corpusSourceMetrics would escape the
// alert check below.
func TestSourceTTLOverridesNameRealSources(t *testing.T) {
	emittable := emittableMetricNames(t)
	for name := range sourceTTLs {
		metrics, ok := corpusSourceMetrics[name]
		require.Truef(t, ok, "source %q has a refresh override but no entry in corpusSourceMetrics", name)
		for _, m := range metrics {
			require.Truef(t, emittable[m], "%s (source %q) is not an emitted metric", m, name)
		}
	}
	require.Len(t, corpusSourceMetrics, len(sourceTTLs))

	c := &liveCollector{ttls: sourceTTLs, s: Sources{
		AssetStaleness:    func(context.Context) []AssetStalenessStat { return []AssetStalenessStat{{Provider: "aws"}} },
		ConnectorCoverage: func(context.Context) []ConnectorCoverageStat { return []ConnectorCoverageStat{{Provider: "aws"}} },
		Unenriched:        func(context.Context) []UnenrichedStat { return []UnenrichedStat{{Severity: "high"}} },
		Unclassified:      func(context.Context) []UnclassifiedStat { return []UnclassifiedStat{{Source: "cspm"}} },
		CheckQuality:      func(context.Context) []CheckQualityStat { return []CheckQualityStat{{CheckID: "c"}} },
		SourceActivity:    func(context.Context) []SourceActivityStat { return []SourceActivityStat{{Source: "cspm"}} },
		OSVScanStaleness:  func(context.Context) []OSVScanStalenessStat { return []OSVScanStalenessStat{{}} },
		FindingAge:        func(context.Context) []FindingAgeStat { return []FindingAgeStat{{}} },
	}}
	reg := prometheus.NewRegistry()
	reg.MustRegister(c)
	testutil.CollectAndCount(reg)
	for name := range sourceTTLs {
		require.Containsf(t, c.cache, name, "no source is read under the name %q", name)
	}
}

// Every alert over a whole-table aggregate must look back, and hold, for at
// least two refresh intervals: then each evaluation window contains a refreshed
// reading and slowing the refresh can neither hide a change nor flap a rule.
func TestCorpusSourceAlertsOutlastTheRefreshInterval(t *testing.T) {
	checked := 0
	for _, g := range loadAlertRules(t).Groups {
		for _, r := range g.Rules {
			for source, metrics := range corpusSourceMetrics {
				minWindow := 2 * sourceTTLs[source]
				for _, metric := range metrics {
					if !strings.Contains(r.Expr, metric+"{") {
						continue
					}
					checked++
					hold, err := parsePromDuration(r.For)
					require.NoErrorf(t, err, "%s: for %q does not parse", r.Alert, r.For)
					require.GreaterOrEqualf(t, hold, minWindow, "%s holds for %s, under two refreshes of %s", r.Alert, r.For, source)
					for _, call := range overTimeCalls(r.Expr) {
						if !strings.Contains(call.body, metric+"{") {
							continue
						}
						window, err := parsePromDuration(call.window)
						require.NoErrorf(t, err, "%s: window %q does not parse", r.Alert, call.window)
						require.GreaterOrEqualf(t, window, minWindow,
							"%s reads %s over %s, but its source refreshes every %s", r.Alert, metric, call.window, sourceTTLs[source])
					}
				}
			}
		}
	}
	require.NotZero(t, checked, "no alert reads a whole-table aggregate; did rules.yaml change shape?")
}
