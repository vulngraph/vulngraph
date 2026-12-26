package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

// The idle shapes beyond unattached volumes and unassociated addresses. Each
// reads the current row of every resource of one type with argMax, never
// FINAL, and applies inventoryReadCond on the raw rows. Each shape grades
// every resource of its type once (a *Verdicts subquery, with no freshness
// filter), and three predicates split the grade: idle, used, or unknown when
// a fact the verdict needs was not read. Listed items are the idle ones seen
// within the window, stale ones the idle ones seen earlier, and unassessed
// ones the unknown ones seen within it: the same rule in all three, so a
// count never means something looser than the list. A failed listing of a
// joined type must never make every resource look orphaned.

// idleSnapshotRows is the current row of every EBS snapshot. backs_ami is
// the collector's verdict ("true", "false"; empty when the region's AMI
// listing was not read); backup is a snapshot AWS Backup or Data Lifecycle
// Manager made and manages.
var idleSnapshotRows = `
	SELECT id,
		argMax(region, synced_at)                                    AS region,
		argMax(account_id, synced_at)                                AS account_id,
		argMax(JSONExtractString(metadata, 'state'), synced_at)      AS snap_state,
		argMax(JSONExtractString(metadata, 'volume_id'), synced_at)  AS volume_id,
		argMax(JSONExtractString(metadata, 'volume_gb'), synced_at)  AS size_gb,
		argMax(JSONExtractString(metadata, 'created_at'), synced_at) AS created,
		argMax(JSONExtractString(metadata, 'backs_ami'), synced_at)  AS backs_ami,
		argMax(mapContains(tags, 'aws:backup:source-resource') OR mapContains(tags, 'aws:dlm:lifecycle-policy-id'), synced_at) AS backup,
		max(last_seen)                                               AS last_seen_at
	FROM assets
	WHERE type = 'ebs_snapshot' AND ` + inventoryReadCond + `
	GROUP BY id`

// volumeReadScopes is every account and region with a volume seen within the
// window: the volume listing there was read. A raw row seen recently is the
// current one, so no argMax is needed.
var volumeReadScopes = `SELECT DISTINCT account_id, region FROM assets
	WHERE type = 'ebs_volume' AND ` + inventoryReadCond + ` AND last_seen >= now() - INTERVAL ? SECOND`

// liveVolumeIDs is every volume seen within the window.
var liveVolumeIDs = `SELECT id FROM assets
	WHERE type = 'ebs_volume' AND ` + inventoryReadCond + ` AND last_seen >= now() - INTERVAL ? SECOND`

// idleSnapshotVerdicts grades every completed snapshot with a known start
// time older than the minimum age that no backup service manages.
// vol_known is false for an empty source volume id or vol-ffffffff (the id
// AWS gives a copied snapshot): its source cannot be judged. Arguments:
// fresh, fresh, min age.
var idleSnapshotVerdicts = `
	SELECT id, region, account_id, size_gb, volume_id, created, backs_ami, last_seen_at,
		(account_id, region) IN (` + volumeReadScopes + `) AS vol_scope_read,
		volume_id NOT IN ('', 'vol-ffffffff')              AS vol_known,
		volume_id IN (` + liveVolumeIDs + `)               AS vol_live
	FROM (` + idleSnapshotRows + `)
	WHERE snap_state = 'completed' AND backup = 0
		AND parseDateTimeBestEffortOrZero(created) > toDateTime(0)
		AND parseDateTimeBestEffortOrZero(created) < now() - INTERVAL ? SECOND`

// A snapshot is idle when it backs no AMI and its known source volume is not
// in a volume listing that was read; used when it backs an AMI or its volume
// is live; unknown otherwise.
const (
	idleSnapshotIdle    = `(backs_ami = 'false' AND vol_scope_read AND vol_known AND NOT vol_live)`
	idleSnapshotUsed    = `(backs_ami = 'true' OR (vol_scope_read AND vol_known AND vol_live))`
	idleSnapshotUnknown = `(NOT ` + idleSnapshotIdle + ` AND NOT ` + idleSnapshotUsed + `)`
)

// idleSnapshotCandidates selects the idle snapshots seen within the window,
// largest source volume first. Arguments: the verdicts', fresh, limit.
var idleSnapshotCandidates = `
SELECT id, region, account_id, size_gb, volume_id, created, last_seen_at
FROM (` + idleSnapshotVerdicts + `)
WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleSnapshotIdle + `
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

// idleImageVerdicts grades every available AMI. Arguments: fresh, fresh.
var idleImageVerdicts = `
	SELECT id, region, account_id, last_seen_at,
		(account_id, region) IN (` + instanceReadScopes + `) AS inst_scope_read,
		id IN (` + liveImageIDs + `)                         AS img_used
	FROM (` + idleImageRows + `)
	WHERE img_state = 'available'`

const (
	idleImageIdle    = `(inst_scope_read AND NOT img_used)`
	idleImageUnknown = `(NOT inst_scope_read AND NOT img_used)`
)

// idleImageCandidates selects the idle AMIs seen within the window.
// Arguments: the verdicts', fresh, limit.
var idleImageCandidates = `
SELECT id, region, account_id, last_seen_at
FROM (` + idleImageVerdicts + `)
WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleImageIdle + `
ORDER BY id
LIMIT ?`

// idleBalancerRows is the current row of every active application or
// network load balancer, with the target groups its listeners forward to and
// whether a listener answers itself (a fixed response or a redirect to
// another host: "true", "false", empty when not read). Classic and gateway
// balancers are not assessed: a Classic one's registered instances are not
// collected.
var idleBalancerRows = `
	SELECT * FROM (
		SELECT id,
			argMax(region, synced_at)                                         AS region,
			argMax(account_id, synced_at)                                     AS account_id,
			argMax(JSONExtractString(metadata, 'type'), synced_at)            AS lb_type,
			argMax(JSONExtractString(metadata, 'state'), synced_at)           AS lb_state,
			argMax(JSONHas(metadata, 'listener_forwarding'), synced_at)       AS fwd_read,
			argMax(JSONExtractString(metadata, 'listener_count'), synced_at)  AS listeners,
			argMax(JSONExtractString(metadata, 'listener_answers_directly'), synced_at) AS answers,
			arrayDistinct(arrayFlatten(arrayMap(x -> JSONExtract(x, 'target_groups', 'Array(String)'),
				JSONExtractArrayRaw(argMax(JSONExtractString(metadata, 'listener_forwarding'), synced_at))))) AS tgs,
			max(last_seen)                                                    AS last_seen_at
		FROM assets
		WHERE type = 'load_balancer' AND ` + inventoryReadCond + `
		GROUP BY id)
	WHERE lb_type IN ('application', 'network') AND lb_state = 'active'`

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
// is joined once against no group. Arguments: fresh, fresh.
var idleBalancerVerdicts = `
	SELECT l.id                      AS id,
		any(l.region)                AS region,
		any(l.account_id)            AS account_id,
		any(l.lb_type)               AS lb_type,
		any(l.fwd_read)              AS fwd_read,
		any(l.listeners)             AS listeners,
		any(l.answers)               AS answers,
		length(any(l.tgs))           AS tg_count,
		countIf(t.tg_id != '' AND t.targets_read = 1 AND t.targets = ''
			AND t.tg_seen >= now() - INTERVAL ? SECOND)  AS empty_tgs,
		countIf(t.tg_id != '' AND t.targets_read = 1 AND t.targets != ''
			AND t.tg_seen >= now() - INTERVAL ? SECOND)  AS used_tgs,
		any(l.last_seen_at)          AS last_seen_at
	FROM (SELECT *, arrayJoin(if(empty(tgs), [''], tgs)) AS tg FROM (` + idleBalancerRows + `)) AS l
	LEFT JOIN (` + idleTargetGroupRows + `) AS t ON t.tg_id = l.tg
	GROUP BY l.id`

// A balancer is idle when every listener was read, none answers itself, and
// either there is no listener or every group they forward to was read with
// no target. A listener that answers a fixed response or redirects to
// another host serves; one that only redirects to HTTPS on the same host
// does not. It is unknown when a listener, whether one answers itself, or a
// forwarded-to group's registration was not read, and nothing read decides
// it as used.
const (
	idleBalancerIdle = `(fwd_read = 1 AND answers = 'false'
		AND ((tg_count = 0 AND listeners = '0') OR (tg_count > 0 AND empty_tgs = tg_count)))`
	idleBalancerUnknown = `(answers != 'true' AND used_tgs = 0
		AND (fwd_read = 0 OR answers = '' OR (tg_count > 0 AND empty_tgs < tg_count)))`
)

// idleBalancerCandidates selects the idle balancers seen within the window.
// Arguments: the verdicts', fresh, limit.
var idleBalancerCandidates = `
SELECT id, region, account_id, lb_type, tg_count, last_seen_at
FROM (` + idleBalancerVerdicts + `)
WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleBalancerIdle + `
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

// A stopped instance outside any Auto Scaling group is idle when its stop
// time was reported and is older than the minimum age (the argument), and
// unknown when no stop time was reported or it cannot be parsed: how long it
// has been stopped is not known.
const (
	idleInstanceStopped = `(inst_state = 'stopped' AND in_asg = 0
		AND parseDateTimeBestEffortOrZero(stopped) > toDateTime(0)
		AND parseDateTimeBestEffortOrZero(stopped) < now() - INTERVAL ? SECOND)`
	idleInstanceUnknown = `(inst_state = 'stopped' AND in_asg = 0
		AND parseDateTimeBestEffortOrZero(stopped) = toDateTime(0))`
)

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

// idleStaleCount counts the resources idle by the same rule as the listed
// ones but last seen before the window: they may already be gone, so they are
// counted, never listed or priced. Arguments: idleStaleArgs.
var idleStaleCount = `
SELECT sum(n) FROM (
	SELECT count() AS n FROM (` + idleRows + `)
	WHERE ` + idleShape + ` AND last_seen_at < now() - INTERVAL ? SECOND
	UNION ALL
	SELECT count() AS n FROM (` + idleSnapshotVerdicts + `)
	WHERE last_seen_at < now() - INTERVAL ? SECOND AND ` + idleSnapshotIdle + `
	UNION ALL
	SELECT count() AS n FROM (` + idleImageVerdicts + `)
	WHERE last_seen_at < now() - INTERVAL ? SECOND AND ` + idleImageIdle + `
	UNION ALL
	SELECT count() AS n FROM (` + idleBalancerVerdicts + `)
	WHERE last_seen_at < now() - INTERVAL ? SECOND AND ` + idleBalancerIdle + `
	UNION ALL
	SELECT count() AS n FROM (` + idleInstanceRows + `)
	WHERE last_seen_at < now() - INTERVAL ? SECOND AND ` + idleInstanceStopped + `
)`

func idleStaleArgs(fresh, snapshotAge, stoppedAge time.Duration) []any {
	f := secs(fresh)
	return []any{
		f,                          // volumes and addresses
		f, f, secs(snapshotAge), f, // snapshot verdicts, then the window
		f, f, f, // image verdicts, then the window
		f, f, f, // balancer verdicts, then the window
		f, secs(stoppedAge), // instances: the window, then the stop age
	}
}

// idleUnassessedCount counts the current resources whose idleness could not
// be decided by the same verdicts. Arguments: idleUnassessedArgs.
var idleUnassessedCount = `
SELECT sum(n) FROM (
	SELECT count() AS n FROM (` + idleSnapshotVerdicts + `)
	WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleSnapshotUnknown + `
	UNION ALL
	SELECT count() AS n FROM (` + idleImageVerdicts + `)
	WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleImageUnknown + `
	UNION ALL
	SELECT count() AS n FROM (` + idleBalancerVerdicts + `)
	WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleBalancerUnknown + `
	UNION ALL
	SELECT count() AS n FROM (` + idleInstanceRows + `)
	WHERE last_seen_at >= now() - INTERVAL ? SECOND AND ` + idleInstanceUnknown + `
)`

func idleUnassessedArgs(fresh, snapshotAge time.Duration) []any {
	f := secs(fresh)
	return []any{
		f, f, secs(snapshotAge), f, // snapshot verdicts, then the window
		f, f, f, // image verdicts, then the window
		f, f, f, // balancer verdicts, then the window
		f, // instances: the window
	}
}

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
	}, idleSnapshotCandidates, secs(fresh), secs(fresh), secs(minAge), secs(fresh), limit)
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

// IdleStale counts the resources idle by the listed items' rule but last
// seen before fresh.
func (r *CHRepo) IdleStale(ctx context.Context, fresh, snapshotAge, stoppedAge time.Duration) (int, error) {
	n, err := r.idleCount(ctx, idleStaleCount, idleStaleArgs(fresh, snapshotAge, stoppedAge)...)
	if err != nil {
		return 0, fmt.Errorf("IdleStale: %w", err)
	}
	return n, nil
}

// IdleUnassessed counts the current resources whose idleness is unknown.
func (r *CHRepo) IdleUnassessed(ctx context.Context, fresh, snapshotAge time.Duration) (int, error) {
	n, err := r.idleCount(ctx, idleUnassessedCount, idleUnassessedArgs(fresh, snapshotAge)...)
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
