package runtimeevent

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/vulngraph/vulngraph/internal/db"
)

const (
	insertTimeout = 10 * time.Second
	readTimeout   = 10 * time.Second
)

const insertRuntimeEvents = `INSERT INTO runtime_events
	(asset_id, cluster, source, rule, bucket_hour, slot, observed_at, severity,
	 namespace, pod, container, image, node, binary, args, message, ingested_at)`

// selectAssetRuleSummaries groups one asset's samples by (source, rule). The
// latest sample's fields come from argMax over observed_at; no FINAL, since the
// grouping already tolerates not-yet-merged duplicates.
const selectAssetRuleSummaries = `SELECT
	source, rule,
	min(observed_at), max(observed_at), uniqExact(bucket_hour),
	argMax(severity, observed_at), argMax(namespace, observed_at), argMax(pod, observed_at),
	argMax(container, observed_at), argMax(image, observed_at), argMax(node, observed_at),
	argMax(binary, observed_at), argMax(args, observed_at), argMax(message, observed_at),
	argMax(cluster, observed_at)
FROM runtime_events
WHERE asset_id = ? AND observed_at >= ?
GROUP BY source, rule
ORDER BY max(observed_at) DESC
LIMIT 50`

// selectPodRuleSummaries is the same read for one pod whose events may have been
// stored against the pod itself or against its owner workload: the two ids are
// the pod's and the owner's (the pod's twice when it has no owner), and the
// sample's own namespace and pod fields narrow the owner's rows to this pod.
const selectPodRuleSummaries = `SELECT
	source, rule,
	min(observed_at), max(observed_at), uniqExact(bucket_hour),
	argMax(severity, observed_at), argMax(namespace, observed_at), argMax(pod, observed_at),
	argMax(container, observed_at), argMax(image, observed_at), argMax(node, observed_at),
	argMax(binary, observed_at), argMax(args, observed_at), argMax(message, observed_at),
	argMax(cluster, observed_at)
FROM runtime_events
WHERE asset_id IN (?, ?) AND namespace = ? AND pod = ? AND observed_at >= ?
GROUP BY source, rule
ORDER BY max(observed_at) DESC
LIMIT 50`

// selectUnmatchedRuleSummaries is the same read for events that matched no
// asset, grouped by the pod the sensor named as well.
const selectUnmatchedRuleSummaries = `SELECT
	source, rule,
	min(observed_at), max(observed_at), uniqExact(bucket_hour),
	argMax(severity, observed_at), namespace, pod,
	argMax(container, observed_at), argMax(image, observed_at), argMax(node, observed_at),
	argMax(binary, observed_at), argMax(args, observed_at), argMax(message, observed_at),
	cluster
FROM runtime_events
WHERE asset_id = '' AND cluster = ? AND observed_at >= ?
GROUP BY namespace, pod, source, rule, cluster
ORDER BY max(observed_at) DESC
LIMIT 50`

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
				row.AssetID, row.Cluster, row.Source, row.Rule, row.BucketHour(), row.Slot(),
				row.ObservedAt, row.Severity, row.Namespace, row.Pod, row.Container, row.Image,
				row.Node, row.Binary, row.Args, row.Message, row.IngestedAt,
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

// ForAsset summarises one asset's samples since the given time, newest
// last-seen first, at most 50 rules.
func (r *CHRepo) ForAsset(ctx context.Context, assetID string, since time.Time) ([]RuleSummary, error) {
	out, err := r.summaries(ctx, selectAssetRuleSummaries, assetID, since)
	if err != nil {
		return nil, fmt.Errorf("ForAsset: %w", err)
	}
	return out, nil
}

// ForPod summarises the samples of one pod stored under either id: the pod's
// own asset id or the id of the workload that owns it. Pass the pod's id twice
// when it has no owner.
func (r *CHRepo) ForPod(ctx context.Context, podAssetID, ownerAssetID, namespace, pod string, since time.Time) ([]RuleSummary, error) {
	out, err := r.summaries(ctx, selectPodRuleSummaries, podAssetID, ownerAssetID, namespace, pod, since)
	if err != nil {
		return nil, fmt.Errorf("ForPod: %w", err)
	}
	return out, nil
}

// Unmatched summarises the cluster's events that matched no asset, grouped by
// (namespace, pod, source, rule), newest last-seen first, at most 50 groups.
func (r *CHRepo) Unmatched(ctx context.Context, cluster string, since time.Time) ([]RuleSummary, error) {
	out, err := r.summaries(ctx, selectUnmatchedRuleSummaries, cluster, since)
	if err != nil {
		return nil, fmt.Errorf("Unmatched: %w", err)
	}
	return out, nil
}

func (r *CHRepo) summaries(ctx context.Context, query string, args ...any) ([]RuleSummary, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var out []RuleSummary
	err := r.ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var s RuleSummary
			var hours uint64
			l := &s.Latest
			if err := rows.Scan(&s.Source, &s.Rule, &s.FirstSeen, &s.LastSeen, &hours,
				&l.Severity, &l.Namespace, &l.Pod, &l.Container, &l.Image, &l.Node,
				&l.Binary, &l.Args, &l.Message, &l.Cluster); err != nil {
				return err
			}
			s.ActiveHours = int(hours)
			s.FirstSeen, s.LastSeen = s.FirstSeen.UTC(), s.LastSeen.UTC()
			l.Source, l.Rule, l.ObservedAt = s.Source, s.Rule, s.LastSeen
			out = append(out, s)
		}
		return nil
	}, query, args...)
	if err != nil {
		return nil, err
	}
	return out, nil
}
