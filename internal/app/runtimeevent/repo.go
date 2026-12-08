package runtimeevent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/db"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const (
	insertTimeout = 10 * time.Second
	readTimeout   = 10 * time.Second
)

const insertRuntimeEvents = `INSERT INTO runtime_events
	(asset_id, cluster, source, rule, bucket_hour, rule_slot, slot, observed_at, severity,
	 namespace, pod, container, image, node, binary, args, message, probe, dest_addr, dest_port, protocol, path, ingested_at)`

// A read is two steps, as for any paged read over an aggregate: the first
// selects the page's keys with only the columns that order them, the second
// hydrates just those keys. Grouping nine argMax string columns over every rule
// an asset has seen would hold state for all of them before the LIMIT applies.
// No FINAL: the grouping tolerates not-yet-merged duplicates.

// The three row filters, each ending in the read window. A pod's events may be
// stored against the pod itself or against its owner workload: the two ids are
// the pod's and the owner's (the pod's twice when it has no owner), and the
// sample's own namespace and pod narrow the owner's rows to this pod.
const (
	whereAsset     = `asset_id = ? AND observed_at >= ?`
	wherePod       = `asset_id IN (?, ?) AND namespace = ? AND pod = ? AND observed_at >= ?`
	whereUnmatched = `asset_id = '' AND cluster = ? AND observed_at >= ?`
)

// severityRowRankSQL is SeverityRank over the severity column of one row.
const severityRowRankSQL = `multiIf(severity = 'emergency', 8, severity = 'alert', 7, severity = 'critical', 6,
	severity = 'error', 5, severity = 'warning', 4, severity = 'notice', 3,
	severity = 'informational', 2, severity = 'debug', 1, 0)`

// severityRankSQL is a group's rank: the max over its rows, a cheap numeric
// aggregate the key step can order by without reading sample text; unknown ranks
// 0, after every known level. The summary shows the severity that has this rank
// (highestSeveritySQL), so what a card shows is what the list was ordered by.
const severityRankSQL = `max(` + severityRowRankSQL + `)`

// highestSeveritySQL is the most severe level any row of the group states.
const highestSeveritySQL = `argMax(severity, ` + severityRowRankSQL + `)`

// selectRuleKeys names the page's (source, rule) pairs, most severe first and
// newest last-seen first within a severity, one past the page to detect more.
const selectRuleKeys = `SELECT source, rule, ` + severityRankSQL + ` AS severity_rank, max(observed_at) AS last_seen
FROM runtime_events
WHERE %s
GROUP BY source, rule
ORDER BY severity_rank DESC, last_seen DESC, source, rule
LIMIT 51`

// selectRuleSummaries hydrates the keys of selectRuleKeys; the latest sample's
// fields come from argMax over observed_at.
const selectRuleSummaries = `SELECT
	source, rule,
	min(observed_at), max(observed_at), uniqExact(bucket_hour), arraySort(groupUniqArray(bucket_hour)),
	argMax(severity, observed_at), argMax(namespace, observed_at), argMax(pod, observed_at),
	argMax(container, observed_at), argMax(image, observed_at), argMax(node, observed_at),
	argMax(binary, observed_at), argMax(args, observed_at), argMax(message, observed_at),
	argMax(probe, observed_at), argMax(dest_addr, observed_at), argMax(dest_port, observed_at),
	argMax(protocol, observed_at), argMax(path, observed_at),
	argMax(cluster, observed_at), ` + highestSeveritySQL + `
FROM runtime_events
WHERE %s AND (source, rule) IN (%s)
GROUP BY source, rule
ORDER BY ` + severityRankSQL + ` DESC, max(observed_at) DESC, source, rule`

// selectUnmatchedKeys is selectRuleKeys for events that matched no asset,
// grouped by the pod the sensor named as well.
const selectUnmatchedKeys = `SELECT namespace, pod, source, rule, ` + severityRankSQL + ` AS severity_rank, max(observed_at) AS last_seen
FROM runtime_events
WHERE ` + whereUnmatched + `
GROUP BY namespace, pod, source, rule
ORDER BY severity_rank DESC, last_seen DESC, namespace, pod, source, rule
LIMIT 51`

// selectUnmatchedSummaries hydrates the keys of selectUnmatchedKeys.
const selectUnmatchedSummaries = `SELECT
	source, rule,
	min(observed_at), max(observed_at), uniqExact(bucket_hour), arraySort(groupUniqArray(bucket_hour)),
	argMax(severity, observed_at), namespace, pod,
	argMax(container, observed_at), argMax(image, observed_at), argMax(node, observed_at),
	argMax(binary, observed_at), argMax(args, observed_at), argMax(message, observed_at),
	argMax(probe, observed_at), argMax(dest_addr, observed_at), argMax(dest_port, observed_at),
	argMax(protocol, observed_at), argMax(path, observed_at),
	cluster, ` + highestSeveritySQL + `
FROM runtime_events
WHERE ` + whereUnmatched + ` AND (namespace, pod, source, rule) IN (%s)
GROUP BY namespace, pod, source, rule, cluster
ORDER BY ` + severityRankSQL + ` DESC, max(observed_at) DESC, namespace, pod, source, rule`

// selectRuleSeen asks whether any sample of the rule is stored against the asset
// since a time; the asset id leads the sorting key, so it reads one asset's parts.
const selectRuleSeen = `SELECT 1 FROM runtime_events WHERE asset_id = ? AND source = ? AND rule = ? AND observed_at >= ? LIMIT 1`

// CHRepo stores runtime events in ClickHouse.
type CHRepo struct {
	ch *db.CH
}

func NewCHRepo(ch *db.CH) *CHRepo { return &CHRepo{ch: ch} }

// Insert writes the rows in one batch. The table is a ReplacingMergeTree keyed
// by slot, so inserting a row twice is safe.
func (r *CHRepo) Insert(ctx context.Context, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, insertTimeout)
	defer cancel()
	err := r.ch.Batch(ctx, insertRuntimeEvents, func(b driver.Batch) error {
		for _, row := range rows {
			if err := b.Append(
				row.AssetID, row.Cluster, row.Source, row.Rule, row.BucketHour(), row.RuleSlot(), row.Slot(),
				row.ObservedAt, row.Severity, row.Namespace, row.Pod, row.Container, row.Image,
				row.Node, row.Binary, row.Args, row.Message, row.Probe, row.DestAddr, row.DestPort, row.Protocol, row.Path, row.IngestedAt,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("Insert: %w", err)
	}
	return nil
}

// RuleSeen reports whether a sample of the rule is stored against the asset
// since the given time.
func (r *CHRepo) RuleSeen(ctx context.Context, assetID, source, rule string, since time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	seen := false
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var one uint8
			if err := rows.Scan(&one); err != nil {
				return err
			}
			seen = true
		}
		return rows.Err()
	}, selectRuleSeen, assetID, source, rule, since)
	if err != nil {
		return false, fmt.Errorf("RuleSeen: %w", err)
	}
	return seen, nil
}

// ForAsset summarises one asset's samples since the given time, most severe
// first and newest last-seen first within a severity, at most PageRules rules.
func (r *CHRepo) ForAsset(ctx context.Context, assetID string, since time.Time) (SummaryPage, error) {
	out, err := r.rules(ctx, whereAsset, []any{assetID, since})
	if err != nil {
		return SummaryPage{}, fmt.Errorf("ForAsset: %w", err)
	}
	return out, nil
}

// ForPod summarises the samples of one pod stored under either id: the pod's
// own asset id or the id of the workload that owns it. Pass the pod's id twice
// when it has no owner.
func (r *CHRepo) ForPod(ctx context.Context, podAssetID, ownerAssetID, namespace, pod string, since time.Time) (SummaryPage, error) {
	out, err := r.rules(ctx, wherePod, []any{podAssetID, ownerAssetID, namespace, pod, since})
	if err != nil {
		return SummaryPage{}, fmt.Errorf("ForPod: %w", err)
	}
	return out, nil
}

// Unmatched summarises the cluster's events that matched no asset, grouped by
// (namespace, pod, source, rule), ordered like ForAsset, at most PageRules
// groups.
func (r *CHRepo) Unmatched(ctx context.Context, cluster string, since time.Time) (SummaryPage, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	filter := []any{cluster, since}
	var keys []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var ns, pod, source, rule string
			var rank uint8
			var last time.Time
			if err := rows.Scan(&ns, &pod, &source, &rule, &rank, &last); err != nil {
				return err
			}
			keys = append(keys, ns, pod, source, rule)
		}
		return rows.Err()
	}, selectUnmatchedKeys, filter...)
	if err != nil {
		return SummaryPage{}, fmt.Errorf("Unmatched: %w", err)
	}
	if len(keys) == 0 {
		return SummaryPage{Rules: []RuleSummary{}}, nil
	}
	more := len(keys) > PageRules*4
	keys = keys[:min(len(keys), PageRules*4)]
	rules, err := r.hydrate(ctx, fmt.Sprintf(selectUnmatchedSummaries, tuples(keys, 4)), append(filter, tupleArgs(keys)...))
	if err != nil {
		return SummaryPage{}, fmt.Errorf("Unmatched: %w", err)
	}
	return SummaryPage{Rules: rules, More: more}, nil
}

// rules runs the two-step read for the asset and pod shapes.
func (r *CHRepo) rules(ctx context.Context, where string, filter []any) (SummaryPage, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var keys []string
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var source, rule string
			var rank uint8
			var last time.Time
			if err := rows.Scan(&source, &rule, &rank, &last); err != nil {
				return err
			}
			keys = append(keys, source, rule)
		}
		return rows.Err()
	}, fmt.Sprintf(selectRuleKeys, where), filter...)
	if err != nil {
		return SummaryPage{}, err
	}
	if len(keys) == 0 {
		return SummaryPage{Rules: []RuleSummary{}}, nil
	}
	more := len(keys) > PageRules*2
	keys = keys[:min(len(keys), PageRules*2)]
	rules, err := r.hydrate(ctx, fmt.Sprintf(selectRuleSummaries, where, tuples(keys, 2)), append(filter, tupleArgs(keys)...))
	if err != nil {
		return SummaryPage{}, err
	}
	return SummaryPage{Rules: rules, More: more}, nil
}

// tuples is the placeholder list of one tuple of the given width per key group,
// built from db.CHIn so no placeholder string is hand-rolled.
func tuples(keys []string, width int) string {
	var groups []string
	for i := 0; i < len(keys); i += width {
		ph, _ := dbutil.CHIn(keys[i : i+width])
		groups = append(groups, "("+ph+")")
	}
	return strings.Join(groups, ",")
}

func tupleArgs(keys []string) []any {
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	return args
}

func (r *CHRepo) hydrate(ctx context.Context, query string, args []any) ([]RuleSummary, error) {
	out := []RuleSummary{}
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var s RuleSummary
			var hours uint64
			var port uint16
			var starts []time.Time
			l := &s.Latest
			if err := rows.Scan(&s.Source, &s.Rule, &s.FirstSeen, &s.LastSeen, &hours, &starts,
				&l.Severity, &l.Namespace, &l.Pod, &l.Container, &l.Image, &l.Node,
				&l.Binary, &l.Args, &l.Message, &l.Probe, &l.DestAddr, &port, &l.Protocol, &l.Path, &l.Cluster, &s.Severity); err != nil {
				return err
			}
			l.DestPort = port
			s.ActiveHours = int(hours)
			s.ActiveHourStarts = utcAll(starts)
			s.FirstSeen, s.LastSeen = s.FirstSeen.UTC(), s.LastSeen.UTC()
			l.Source, l.Rule, l.ObservedAt = s.Source, s.Rule, s.LastSeen
			out = append(out, s)
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func utcAll(ts []time.Time) []time.Time {
	out := make([]time.Time, len(ts))
	for i, t := range ts {
		out[i] = t.UTC()
	}
	return out
}
