package finding

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// SourceActivity is one finding source's production recency: the newest
// last_observed_at across its findings, in Unix seconds, or 0 for a source
// that is expected to produce but never has. Mirrors obs.SourceActivityStat —
// this is its ClickHouse-side precursor.
type SourceActivity struct {
	Source           string
	LastActivityUnix int64
}

// ExpectedActivitySources are the platform's automated, continuously-producing
// finding sources — the ones it is meaningful to page on if they go dark. This
// is deliberately NOT "every source this tree can declare"
// (coverage.DeclaredSources, an AST scan of .go files that cmd/coverage-gen
// runs offline; the production image ships only the compiled binary, no
// source tree, so it cannot be called from here) and it deliberately excludes
// sources that have no production SLA to alert on, such as
// openvas, qualys, burp and custom (scan.validImportSources): human-triggered
// external-scanner imports. Nobody importing a scan for months is normal, not
// a failure — there is no cadence to be dark against.
//
// A hand-kept list is exactly the artefact internal/app/coverage's own doc
// comment warns drifts silently — TestExpectedActivitySourcesAccountsForEveryDeclaredSource
// (source_activity_coverage_test.go, an external finding_test package: coverage
// transitively imports finding via enrich, so the guard can't live in-package
// without a cycle) keeps this one honest by failing when a source
// coverage.DeclaredSources finds isn't accounted for here one way or the
// other, so adding a new automated producer without a conscious decision here
// breaks the build instead of silently staying invisible to
// GraphFindingSourceDark.
var ExpectedActivitySources = []string{
	"cspm",
	"supply_chain",
	"ghas_code_scanning",
	"ghas_secrets",
	"iac",
	"iac_terraform",
	"ci_access",
}

// RetiredSources are producers that no longer run, whose findings remain.
var RetiredSources = []string{"nuclei", "openvas", "qualys", "burp", "custom"}

// KnownSources is every finding source, sorted: the automated producers
// (ExpectedActivitySources), the ones with no activity SLA
// (ExcludedActivitySources), which together hold every source the tree can
// declare, and the retired ones whose findings remain.
func KnownSources() []string {
	out := append(slices.Clone(ExpectedActivitySources), RetiredSources...)
	for s := range ExcludedActivitySources {
		out = append(out, s)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// ExcludedActivitySources is the other half of the conscious-decision pair
// TestExpectedActivitySourcesAccountsForEveryDeclaredSource enforces: every
// source coverage.DeclaredSources finds in the tree must be named in exactly
// one of ExpectedActivitySources or here, with the reason it has no
// darkness-alerting SLA. A source appearing in neither fails that test loudly
// instead of silently never reaching GraphFindingSourceDark. Exported (not
// just used internally) because the guard test that reads it lives in an
// external finding_test package to avoid the coverage->enrich->finding cycle.
var ExcludedActivitySources = map[string]string{
	"vm_vuln": "derived VM fleet CVEs (internal/jobs/vmvuln.go) — silent by construction in any estate with no " +
		"SSM/OS Config inventory or no vulnerable VM package; inventory liveness is the package_inventory stamp's job, not a dark-source alert",
	"aws_guardduty": "GuardDuty threats (internal/collect/aws/guardduty.go) — only on installs with an AWS connector, and " +
		"silent by construction in an account with no threats; a listing that fails or is capped opens its own " +
		"aws-guardduty-listing-unread coverage finding, so a broken read is visible without a dark-source alert",
	"aws_cost_anomaly": "security spend anomalies (internal/jobs/cost_security.go) — only with an AWS connector whose role allows " +
		"ce:GetCostAndUsage, and silent by construction in an estate whose Bedrock and EC2 spend stays on its baseline; whether the rules " +
		"could judge each connector is GET /api/cost/security-anomalies' status, not a dark-source alert",
	"gcp_scc": "Security Command Center threats (internal/jobs/scc.go) — only with SCC configured, and silent by " +
		"construction in an organization with no active threats. A fetch that runs and fails opens its own " +
		"gcp-scc-listing-unread coverage finding; a refresh_scc job that never runs at all opens nothing and is " +
		"left to the job-queue alerts (a periodic job stuck or failing), not to this one",
	"azure_defender": "Defender for Cloud alerts (internal/collect/azure/defender_alerts.go) — only on installs with an Azure " +
		"connector, and silent by construction in a subscription with no alerts; a read that fails opens its own " +
		"azure-defender-alerts-unread coverage finding, so a broken read is visible without a dark-source alert",
	"image_content": "secrets and known-malware files inside container images (internal/scanner/imagevuln/content.go) — off unless " +
		"IMAGE_CONTENT_SCAN=on, and silent by construction in any estate whose images hold no provider credential; scan coverage is its own coverage finding, not a dark-source alert",
	"base_image": "derived container base-image findings (internal/jobs/baseimage.go) — silent by construction in any estate whose " +
		"running images are all on supported, CVE-free bases; identification coverage is graph_base_image_running_images' job, not a dark-source alert",
}

// sourceActivityQ is the newest last_observed_at per source that has ever
// produced a finding. Unlike mustFixCoverageBySource/checkQualityQ this needs
// no inner argMax-by-id dedup: those pick a field that represents CURRENT
// state (resolved_at, must_fix_class) off the right ReplacingMergeTree row
// version, but an older row-version of a finding can never carry a LARGER
// last_observed_at than its current version — every producer only ever moves
// it forward (Service.RecordObserved stamps `now`) — so a plain MAX across
// every row-version already gives the right answer. No FINAL, no
// filtered-FINAL full scan (CLAUDE.md).
//
// No resolved_at filter either: "is this source still running" doesn't care
// whether the specific finding it last touched is open or resolved — a
// resolved finding's last_observed_at still proves the source was alive then.
//
// Sources with zero findings at all have no row here and are not this
// query's job to report — see ExpectedActivitySources and mergeExpectedSources.
const sourceActivityQ = `SELECT source, max(last_observed_at) AS last_observed
	FROM findings
	GROUP BY source`

// sourceActivityTimeout must stay at or below obs.scrapeBudget (8s): the
// scrape wraps every source's read in one shared context.WithTimeout, and
// nesting keeps the EARLIER deadline, so a longer value here would never
// actually apply — see CheckQualityTimeout's neighboring comment for the
// same constraint.
const sourceActivityTimeout = 8 * time.Second

// SourceActivity returns the newest last_observed_at for every source that has
// ever produced at least one finding. It does NOT include a zero-row expected
// source — merging those in is mergeExpectedSources' job, called from
// Service.SourceActivity below, so this method (like its CHRepo siblings)
// stays a direct reflection of what ClickHouse actually holds.
func (r *CHRepo) SourceActivity(ctx context.Context) ([]SourceActivity, error) {
	qCtx, cancel := context.WithTimeout(ctx, sourceActivityTimeout)
	defer cancel()

	var out []SourceActivity
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			var (
				source       string
				lastObserved time.Time
			)
			if err := rows.Scan(&source, &lastObserved); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			// last_observed_at DEFAULT 0 is the ClickHouse DateTime zero value,
			// which IS the Unix epoch — .Unix() already reports 0 for it with no
			// IsZero special-casing needed.
			out = append(out, SourceActivity{Source: source, LastActivityUnix: lastObserved.Unix()})
		}
		return rows.Err()
	}, sourceActivityQ)
	if err != nil {
		return nil, fmt.Errorf("SourceActivity: %w", err)
	}
	return out, nil
}

// mergeExpectedSources is the Go-side "LEFT JOIN" ClickHouse's GROUP BY can't
// express: ZERO IS A FINDING (obs.SourceActivityStat's doc comment) — a source
// that has never produced anything has no row in live to aggregate over, and
// omitting it here is indistinguishable from omitting it because it isn't
// expected at all. Seed a map from expected, overlay live on top, so a
// zero-finding expected source still reports LastActivityUnix: 0 instead of
// vanishing from the series set. Any live source NOT in expected (a check that
// isn't in ExpectedActivitySources yet) is kept too, never dropped — this
// merge only ever adds rows, never hides real activity.
//
// Same shape as internal/app/coverage/service.go's sourceFacts, which solves
// the identical "enumerate every expected X even with zero rows" problem for
// the offline coverage-gen report; this is that pattern's live-metrics twin.
func mergeExpectedSources(live []SourceActivity, expected []string) []SourceActivity {
	bySource := make(map[string]SourceActivity, len(expected)+len(live))
	for _, s := range expected {
		bySource[s] = SourceActivity{Source: s}
	}
	for _, sa := range live {
		bySource[sa.Source] = sa
	}
	out := make([]SourceActivity, 0, len(bySource))
	for _, sa := range bySource {
		out = append(out, sa)
	}
	return out
}

// SourceActivity reports, per expected source (see ExpectedActivitySources),
// the newest last_observed_at across its findings — the direct "did this
// source run?" signal behind graph_source_last_activity_timestamp_seconds and
// the GraphFindingSourceDark alert. A source with zero findings at all reports
// LastActivityUnix: 0, not an omitted row, which is what lets the alert catch
// a source that has NEVER run as loudly as one that stopped.
func (s *Service) SourceActivity(ctx context.Context) ([]SourceActivity, error) {
	live, err := s.repo.SourceActivity(ctx)
	if err != nil {
		return nil, fmt.Errorf("SourceActivity: %w", err)
	}
	active := make([]SourceActivity, 0, len(live))
	for _, activity := range live {
		// Retired producers retain historical findings, but cannot produce fresh
		// activity and must not trigger a permanently stale-source alert.
		if !slices.Contains(RetiredSources, activity.Source) {
			active = append(active, activity)
		}
	}
	return mergeExpectedSources(active, ExpectedActivitySources), nil
}
