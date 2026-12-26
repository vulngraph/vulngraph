package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// The idle shapes beyond unattached volumes and unassociated addresses. Each
// reads the current row of every resource of one type with argMax, never
// FINAL, and applies inventoryReadCond on the raw rows. A shape that joins
// another type (a snapshot's volume, an AMI's instances, a balancer's target
// groups) lists a resource only when that type was read for the same account
// and region within the freshness window, or the group's own row was: a
// failed listing must never make every resource look orphaned. The resources
// it could not decide are counted by idleUnassessedCount.

// idleSnapshotRows is the current row of every EBS snapshot.
var idleSnapshotRows = `
	SELECT id,
		argMax(region, synced_at)                                    AS region,
		argMax(account_id, synced_at)                                AS account_id,
		argMax(JSONExtractString(metadata, 'state'), synced_at)      AS snap_state,
		argMax(JSONExtractString(metadata, 'volume_id'), synced_at)  AS volume_id,
		argMax(JSONExtractString(metadata, 'volume_gb'), synced_at)  AS size_gb,
		argMax(JSONExtractString(metadata, 'created_at'), synced_at) AS created,
		max(last_seen)                                               AS last_seen_at
	FROM assets
	WHERE type = 'ebs_snapshot' AND ` + inventoryReadCond + `
	GROUP BY id`

// idleSnapshotOld is a completed snapshot with a known start time older than
// the minimum age (the second argument).
const idleSnapshotOld = `snap_state = 'completed'
	AND parseDateTimeBestEffortOrZero(created) > toDateTime(0)
	AND parseDateTimeBestEffortOrZero(created) < now() - INTERVAL ? SECOND`

// volumeReadScopes is every account and region with a volume seen within the
// window: the volume listing there was read. A raw row seen recently is the
// current one, so no argMax is needed.
var volumeReadScopes = `SELECT DISTINCT account_id, region FROM assets
	WHERE type = 'ebs_volume' AND ` + inventoryReadCond + ` AND last_seen >= now() - INTERVAL ? SECOND`

// liveVolumeIDs is every volume seen within the window.
var liveVolumeIDs = `SELECT id FROM assets
	WHERE type = 'ebs_volume' AND ` + inventoryReadCond + ` AND last_seen >= now() - INTERVAL ? SECOND`

// idleSnapshotCandidates selects old snapshots whose source volume is not in
// a volume listing that was read, largest source volume first. Arguments:
// fresh, min age, fresh, fresh, limit.
var idleSnapshotCandidates = `
SELECT id, region, account_id, size_gb, volume_id, created, last_seen_at
FROM (` + idleSnapshotRows + `)
WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleSnapshotOld + `
	AND (account_id, region) IN (` + volumeReadScopes + `)
	AND volume_id NOT IN (` + liveVolumeIDs + `)
ORDER BY toUInt32OrZero(size_gb) DESC, id
LIMIT ?`

// idleImageRows is the current row of every AMI the accounts own.
var idleImageRows = `
	SELECT id,
		argMax(region, synced_at)                               AS region,
		argMax(account_id, synced_at)                           AS account_id,
		argMax(JSONExtractString(metadata, 'state'), synced_at) AS img_state,
		max(last_seen)                                          AS last_seen_at
	FROM assets
	WHERE type = 'ami' AND ` + inventoryReadCond + `
	GROUP BY id`

// instanceReadScopes is every account and region with an instance seen
// within the window: the instance listing there was read.
var instanceReadScopes = `SELECT DISTINCT account_id, region FROM assets
	WHERE type = 'ec2_instance' AND ` + inventoryReadCond + ` AND last_seen >= now() - INTERVAL ? SECOND`

// liveImageIDs is the image of every instance seen within the window, in
// any account: an AMI shared to another connected account counts as used.
var liveImageIDs = `SELECT JSONExtractString(metadata, 'image_id') FROM assets
	WHERE type = 'ec2_instance' AND ` + inventoryReadCond + ` AND last_seen >= now() - INTERVAL ? SECOND`

// idleImageCandidates selects available AMIs no instance runs. Arguments:
// fresh, fresh, fresh, limit.
var idleImageCandidates = `
SELECT id, region, account_id, last_seen_at
FROM (` + idleImageRows + `)
WHERE img_state = 'available' AND last_seen_at >= now() - INTERVAL ? SECOND
	AND (account_id, region) IN (` + instanceReadScopes + `)
	AND id NOT IN (` + liveImageIDs + `)
ORDER BY id
LIMIT ?`

// idleBalancerRows is the current row of every active application or
// network load balancer seen within the window (the argument), with the
// target groups its listeners forward to. Classic and gateway balancers are
// not assessed: a Classic one's registered instances are not collected.
var idleBalancerRows = `
	SELECT * FROM (
		SELECT id,
			argMax(region, synced_at)                                         AS region,
			argMax(account_id, synced_at)                                     AS account_id,
			argMax(JSONExtractString(metadata, 'type'), synced_at)            AS lb_type,
			argMax(JSONExtractString(metadata, 'state'), synced_at)           AS lb_state,
			argMax(JSONHas(metadata, 'listener_forwarding'), synced_at)       AS fwd_read,
			argMax(JSONExtractString(metadata, 'listener_count'), synced_at)  AS listeners,
			arrayDistinct(arrayFlatten(arrayMap(x -> JSONExtract(x, 'target_groups', 'Array(String)'),
				JSONExtractArrayRaw(argMax(JSONExtractString(metadata, 'listener_forwarding'), synced_at))))) AS tgs,
			max(last_seen)                                                    AS last_seen_at
		FROM assets
		WHERE type = 'load_balancer' AND ` + inventoryReadCond + `
		GROUP BY id)
	WHERE lb_type IN ('application', 'network') AND lb_state = 'active'
		AND last_seen_at >= now() - INTERVAL ? SECOND`

// idleTargetGroupRows is the current row of every target group: whether its
// registrations were read (an absent key is unread) and the targets.
var idleTargetGroupRows = `
	SELECT id                                                     AS tg_id,
		argMax(JSONHas(metadata, 'targets'), synced_at)            AS targets_read,
		argMax(JSONExtractString(metadata, 'targets'), synced_at)  AS targets,
		max(last_seen)                                             AS tg_seen
	FROM assets
	WHERE type = 'lb_target_group' AND ` + inventoryReadCond + `
	GROUP BY id`

// idleBalancerVerdicts grades each balancer from its listeners and the
// groups they forward to: empty_tgs counts the groups read within the window
// with no target, used_tgs those with one. A balancer with no target group
// is joined once against no group. Arguments: fresh, fresh, fresh.
var idleBalancerVerdicts = `
	SELECT l.id                      AS id,
		any(l.region)                AS region,
		any(l.account_id)            AS account_id,
		any(l.lb_type)               AS lb_type,
		any(l.fwd_read)              AS fwd_read,
		any(l.listeners)             AS listeners,
		length(any(l.tgs))           AS tg_count,
		countIf(t.tg_id != '' AND t.targets_read = 1 AND t.targets = ''
			AND t.tg_seen >= now() - INTERVAL ? SECOND)  AS empty_tgs,
		countIf(t.tg_id != '' AND t.targets_read = 1 AND t.targets != ''
			AND t.tg_seen >= now() - INTERVAL ? SECOND)  AS used_tgs,
		any(l.last_seen_at)          AS last_seen_at
	FROM (SELECT *, arrayJoin(if(empty(tgs), [''], tgs)) AS tg FROM (` + idleBalancerRows + `)) AS l
	LEFT JOIN (` + idleTargetGroupRows + `) AS t ON t.tg_id = l.tg
	GROUP BY l.id`

// idleBalancerIdle: every listener was read, and either there is none or
// every group they forward to was read with no target. A listener that only
// redirects or answers fixed responses still serves, so it is not idle.
const idleBalancerIdle = `fwd_read = 1 AND ((tg_count = 0 AND listeners = '0') OR (tg_count > 0 AND empty_tgs = tg_count))`

// idleBalancerUnknown: a listener or a forwarded-to group's registration was
// not read, and no read group has a target to decide it as used.
const idleBalancerUnknown = `(fwd_read = 0 OR (tg_count > 0 AND used_tgs = 0 AND empty_tgs < tg_count))`

// idleBalancerCandidates selects the idle balancers. Arguments: fresh,
// fresh, fresh, limit.
var idleBalancerCandidates = `
SELECT id, region, account_id, lb_type, tg_count, last_seen_at
FROM (` + idleBalancerVerdicts + `)
WHERE ` + idleBalancerIdle + `
ORDER BY id
LIMIT ?`

// idleInstanceRows is the current row of every EC2 instance, with its stop
// time, root volume and whether an Auto Scaling group owns it (a warm pool
// keeps instances stopped on purpose).
var idleInstanceRows = `
	SELECT id,
		argMax(region, synced_at)                                         AS region,
		argMax(account_id, synced_at)                                     AS account_id,
		argMax(JSONExtractString(metadata, 'state'), synced_at)           AS inst_state,
		argMax(JSONExtractString(metadata, 'stopped_at'), synced_at)      AS stopped,
		argMax(JSONExtractString(metadata, 'root_volume_id'), synced_at)  AS root_volume,
		argMax(mapContains(tags, 'aws:autoscaling:groupName'), synced_at) AS in_asg,
		max(last_seen)                                                    AS last_seen_at
	FROM assets
	WHERE type = 'ec2_instance' AND ` + inventoryReadCond + `
	GROUP BY id`

// idleInstanceStopped is a stopped instance outside any Auto Scaling group,
// stopped longer than the minimum age (the argument) or since a time EC2 did
// not report.
const idleInstanceStopped = `inst_state = 'stopped' AND in_asg = 0
	AND (stopped = '' OR parseDateTimeBestEffortOrZero(stopped) < now() - INTERVAL ? SECOND)`

// idleRootVolumes is the current row of every stopped instance's root volume.
var idleRootVolumes = `
	SELECT id                                                     AS vol_id,
		argMax(JSONExtractString(metadata, 'size_gb'), synced_at)     AS vol_size,
		argMax(JSONExtractString(metadata, 'volume_type'), synced_at) AS vol_type,
		max(last_seen)                                                AS vol_seen
	FROM assets
	WHERE type = 'ebs_volume' AND ` + inventoryReadCond + `
		AND id IN (SELECT JSONExtractString(metadata, 'root_volume_id') FROM assets
			WHERE type = 'ec2_instance' AND JSONExtractString(metadata, 'state') = 'stopped')
	GROUP BY id`

// idleStoppedCandidates selects the stopped instances with their root
// volume's size and type, largest root volume first. A root volume not seen
// within the window is reported as not found. Arguments: fresh, fresh, min
// age, limit.
var idleStoppedCandidates = `
SELECT i.id, i.region, i.account_id, i.stopped, i.root_volume,
	v.vol_size, v.vol_type, v.vol_seen >= now() - INTERVAL ? SECOND AS vol_fresh, i.last_seen_at
FROM (` + idleInstanceRows + `) AS i
LEFT JOIN (` + idleRootVolumes + `) AS v ON v.vol_id = i.root_volume
WHERE i.last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleInstanceStopped + `
ORDER BY toUInt32OrZero(v.vol_size) DESC, i.id
LIMIT ?`

// idleStaleCount counts the resources of every idle shape, by their own
// facts, last seen before the window: they may already be gone, so they are
// counted, never listed or priced. Arguments: fresh, fresh, snapshot age,
// fresh, fresh, fresh, stopped age.
var idleStaleCount = `
SELECT sum(n) FROM (
	SELECT count() AS n FROM (` + idleRows + `)
	WHERE ` + idleShape + ` AND last_seen_at < now() - INTERVAL ? SECOND
	UNION ALL
	SELECT count() AS n FROM (` + idleSnapshotRows + `)
	WHERE last_seen_at < now() - INTERVAL ? SECOND AND ` + idleSnapshotOld + `
	UNION ALL
	SELECT count() AS n FROM (` + idleImageRows + `)
	WHERE img_state = 'available' AND last_seen_at < now() - INTERVAL ? SECOND
	UNION ALL
	SELECT count() AS n FROM (
		SELECT id, argMax(JSONExtractString(metadata, 'type'), synced_at) AS lb_type,
			argMax(JSONExtractString(metadata, 'state'), synced_at) AS lb_state, max(last_seen) AS last_seen_at
		FROM assets WHERE type = 'load_balancer' AND ` + inventoryReadCond + ` GROUP BY id)
	WHERE lb_type IN ('application', 'network') AND lb_state = 'active' AND last_seen_at < now() - INTERVAL ? SECOND
	UNION ALL
	SELECT count() AS n FROM (` + idleInstanceRows + `)
	WHERE last_seen_at < now() - INTERVAL ? SECOND AND ` + idleInstanceStopped + `
)`

// idleUnassessedCount counts the current resources whose idleness could not
// be decided: snapshots and AMIs in an account and region whose volumes or
// instances were not read, and balancers with a listener or a forwarded-to
// group's registration unread. Arguments: fresh, snapshot age, fresh, fresh,
// fresh, fresh, fresh, fresh.
var idleUnassessedCount = `
SELECT sum(n) FROM (
	SELECT count() AS n FROM (` + idleSnapshotRows + `)
	WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleSnapshotOld + `
		AND (account_id, region) NOT IN (` + volumeReadScopes + `)
	UNION ALL
	SELECT count() AS n FROM (` + idleImageRows + `)
	WHERE img_state = 'available' AND last_seen_at >= now() - INTERVAL ? SECOND
		AND (account_id, region) NOT IN (` + instanceReadScopes + `)
	UNION ALL
	SELECT count() AS n FROM (` + idleBalancerVerdicts + `)
	WHERE ` + idleBalancerUnknown + `
)`

// idleQueryTimeout bounds each idle read.
const idleQueryTimeout = 15 * time.Second

func secs(d time.Duration) int64 { return int64(d.Seconds()) }

// IdleSnapshots returns up to limit snapshots older than minAge whose source
// volume is gone, largest source volume first.
func (r *CHRepo) IdleSnapshots(ctx context.Context, fresh, minAge time.Duration, limit int) ([]IdleResource, error) {
	qCtx, cancel := context.WithTimeout(ctx, idleQueryTimeout)
	defer cancel()
	var out []IdleResource
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			res := IdleResource{Type: "ebs_snapshot", Reason: IdleOrphanedSnapshot}
			var size, created string
			if err := rows.Scan(&res.ID, &res.Region, &res.AccountID, &size, &res.RefID, &created, &res.LastSeen); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			res.SizeGB, res.SizeKnown = parseSizeGB(size)
			res.CreatedAt = parseRFC3339(created)
			out = append(out, res)
		}
		return rows.Err()
	}, idleSnapshotCandidates, secs(fresh), secs(minAge), secs(fresh), secs(fresh), limit)
	if err != nil {
		return nil, fmt.Errorf("IdleSnapshots: %w", err)
	}
	return out, nil
}

// IdleImages returns up to limit available AMIs no instance runs.
func (r *CHRepo) IdleImages(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error) {
	qCtx, cancel := context.WithTimeout(ctx, idleQueryTimeout)
	defer cancel()
	var out []IdleResource
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			res := IdleResource{Type: "ami", Reason: IdleUnusedImage}
			if err := rows.Scan(&res.ID, &res.Region, &res.AccountID, &res.LastSeen); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			out = append(out, res)
		}
		return rows.Err()
	}, idleImageCandidates, secs(fresh), secs(fresh), secs(fresh), limit)
	if err != nil {
		return nil, fmt.Errorf("IdleImages: %w", err)
	}
	return out, nil
}

// IdleLoadBalancers returns up to limit idle application and network load
// balancers.
func (r *CHRepo) IdleLoadBalancers(ctx context.Context, fresh time.Duration, limit int) ([]IdleResource, error) {
	qCtx, cancel := context.WithTimeout(ctx, idleQueryTimeout)
	defer cancel()
	var out []IdleResource
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			res := IdleResource{Type: "load_balancer", Reason: IdleLoadBalancer}
			var groups uint64
			if err := rows.Scan(&res.ID, &res.Region, &res.AccountID, &res.LBType, &groups, &res.LastSeen); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			res.TargetGroups = int(groups)
			out = append(out, res)
		}
		return rows.Err()
	}, idleBalancerCandidates, secs(fresh), secs(fresh), secs(fresh), limit)
	if err != nil {
		return nil, fmt.Errorf("IdleLoadBalancers: %w", err)
	}
	return out, nil
}

// IdleStoppedInstances returns up to limit instances stopped longer than
// minAge, largest root volume first.
func (r *CHRepo) IdleStoppedInstances(ctx context.Context, fresh, minAge time.Duration, limit int) ([]IdleResource, error) {
	qCtx, cancel := context.WithTimeout(ctx, idleQueryTimeout)
	defer cancel()
	var out []IdleResource
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			res := IdleResource{Type: "ec2_instance", Reason: IdleStoppedInstance}
			var (
				stopped, size string
				volFresh      uint8
			)
			if err := rows.Scan(&res.ID, &res.Region, &res.AccountID, &stopped, &res.RefID,
				&size, &res.VolumeType, &volFresh, &res.LastSeen); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			res.StoppedAt = parseRFC3339(stopped)
			res.RefFound = res.RefID != "" && volFresh == 1
			if res.RefFound {
				res.SizeGB, res.SizeKnown = parseSizeGB(size)
			} else {
				res.VolumeType = ""
			}
			out = append(out, res)
		}
		return rows.Err()
	}, idleStoppedCandidates, secs(fresh), secs(fresh), secs(minAge), limit)
	if err != nil {
		return nil, fmt.Errorf("IdleStoppedInstances: %w", err)
	}
	return out, nil
}

// IdleStale counts the resources of every idle shape last seen before fresh.
func (r *CHRepo) IdleStale(ctx context.Context, fresh, snapshotAge, stoppedAge time.Duration) (int, error) {
	n, err := r.idleCount(ctx, idleStaleCount,
		secs(fresh), secs(fresh), secs(snapshotAge), secs(fresh), secs(fresh), secs(fresh), secs(stoppedAge))
	if err != nil {
		return 0, fmt.Errorf("IdleStale: %w", err)
	}
	return n, nil
}

// IdleUnassessed counts the current resources whose idleness is unknown.
func (r *CHRepo) IdleUnassessed(ctx context.Context, fresh, snapshotAge time.Duration) (int, error) {
	n, err := r.idleCount(ctx, idleUnassessedCount,
		secs(fresh), secs(snapshotAge), secs(fresh), secs(fresh), secs(fresh), secs(fresh), secs(fresh), secs(fresh))
	if err != nil {
		return 0, fmt.Errorf("IdleUnassessed: %w", err)
	}
	return n, nil
}

func (r *CHRepo) idleCount(ctx context.Context, query string, args ...any) (int, error) {
	qCtx, cancel := context.WithTimeout(ctx, idleQueryTimeout)
	defer cancel()
	var n uint64 // count() is UInt64; downcast explicitly (CLAUDE.md)
	err := r.ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
			if err := rows.Scan(&n); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
		}
		return rows.Err()
	}, query, args...)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// parseRFC3339 reads a collector timestamp; anything else is unknown (zero).
func parseRFC3339(v string) time.Time {
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}
