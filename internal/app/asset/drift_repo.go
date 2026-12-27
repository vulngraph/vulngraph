package asset

import (
	"context"
	"fmt"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/jackc/pgx/v5"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The Postgres-backed drift feed: connector_asset_hashes rows, classified
// and given their ClickHouse context.

// pgDriftQueryTimeout bounds each Postgres feed query on its own, so one slow
// page cannot hold a whole window read.
const pgDriftQueryTimeout = 15 * time.Second

// pgDriftNew queries connector_asset_hashes for assets first inserted within the
// lookback window (change_count = 0 means the hash was never updated after first insert).
const pgDriftNew = `
SELECT
    asset_id,
    curr_name,
    curr_public_ip,
    first_seen_at
FROM connector_asset_hashes
WHERE first_seen_at >= now() - ($1 * INTERVAL '1 second')
  AND change_count = 0
  AND (first_seen_at, asset_id) < ($3, $4)
ORDER BY first_seen_at DESC, asset_id DESC
LIMIT $2
`

// pgDriftChanged queries connector_asset_hashes for assets whose hash changed within
// the lookback window and whose name or public IP actually differs from before.
const pgDriftChanged = `
SELECT
    asset_id,
    curr_name,
    curr_public_ip,
    prev_name,
    prev_public_ip,
    last_changed_at
FROM connector_asset_hashes
WHERE last_changed_at >= now() - ($1 * INTERVAL '1 second')
  AND change_count > 0
  AND (curr_public_ip != prev_public_ip OR curr_name != prev_name)
  AND (last_changed_at, asset_id) < ($3, $4)
  %s
ORDER BY last_changed_at DESC, asset_id DESC
LIMIT $2
`

// pgDriftChangedKind narrows pgDriftChanged to one kind with the same
// public-IP rule classifyHashChange applies, so a kind-filtered read is not a
// client-side filter over a capped feed. An empty kind reads every change.
var pgDriftChangedKind = map[DriftKind]string{
	"":                       "",
	DriftKindNewExposure:     "AND prev_public_ip = '' AND curr_public_ip != ''",
	DriftKindRemovedExposure: "AND prev_public_ip != '' AND curr_public_ip = ''",
	DriftKindChanged:         "AND NOT (prev_public_ip = '' AND curr_public_ip != '') AND NOT (prev_public_ip != '' AND curr_public_ip = '')",
}

// classifyHashChange fills a changed asset's Field/OldValue/NewValue and
// Kind from its previous name and public IP. The row is keyed by the stable
// asset ID (connector_asset_hashes' (connector_id, asset_id)), so a rename is
// just another field change and never hides what happened to the IP.
//
// Gaining or losing a public IP is an EXPOSURE change, not a field edit:
// "" -> a real address means this resource is now reachable from the
// internet. Reported as a generic "changed" it renders identically to a pod
// being scheduled — so, e.g., a managed database replica going public could sit
// unnoticed among a batch of churn rows. That holds when the same sync also
// renamed the resource.
func classifyHashChange(ev *DriftEvent, prevName, prevIP string) {
	ipChanged := ev.PublicIP != prevIP
	nameChanged := ev.AssetName != prevName
	switch {
	case ipChanged && nameChanged:
		ev.Field = "public_ip,name"
		ev.OldValue = prevIP + " / " + prevName
		ev.NewValue = ev.PublicIP + " / " + ev.AssetName
	case ipChanged:
		ev.Field = "public_ip"
		ev.OldValue = prevIP
		ev.NewValue = ev.PublicIP
	default:
		// pgDriftChanged's WHERE pre-filters to a name-or-IP diff.
		ev.Field = "name"
		ev.OldValue = prevName
		ev.NewValue = ev.AssetName
		ev.FirstRecorded = PlaceholderName(ev.AssetID, prevName)
	}
	switch {
	case prevIP == "" && ev.PublicIP != "":
		ev.Kind = DriftKindNewExposure
	case prevIP != "" && ev.PublicIP == "":
		ev.Kind = DriftKindRemovedExposure
	default:
		ev.Kind = DriftKindChanged
	}
}

// pgAssetContext fetches type/provider/region/account_id from ClickHouse for a
// batch of asset IDs. Used to enrich the Postgres-sourced drift events.
// inventory is inventoryReadCond on each id's latest row: 0 marks a dead
// ephemeral resource or an IaC declaration, which the feed drops.
var pgAssetContext = `
SELECT
    id,
    argMax(toUInt8(` + inventoryReadCond + `), synced_at) AS inventory,
    argMax(type, synced_at)       AS asset_type,
    argMax(provider, synced_at)   AS provider,
    argMax(account_id, synced_at) AS account_id,
    argMax(region, synced_at)     AS region,
    argMax(domain, synced_at)     AS domain,
    argMax(endpoint, synced_at)   AS endpoint,
    argMax(private_ip, synced_at) AS private_ip,
    ` + driftCreatedRaw + ` AS created_raw,
    ` + driftCreatedSource + ` AS created_source
FROM assets
WHERE id IN (%s)
GROUP BY id
`

// assetCtx holds ClickHouse context for one asset.
type assetCtx struct {
	inventory uint8
	assetType string
	provider  string
	accountID string
	region    string
	domain    string
	endpoint  string
	privateIP string
	// createdRaw and createdSource are the asset's own creation time and
	// its inference source, as driftNewAssets reads them.
	createdRaw    string
	createdSource string
}

// parseCreatedAt reads a collected creation time; nil when none was
// collected or it does not parse.
func parseCreatedAt(raw string) *time.Time {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil
	}
	return &t
}

// ReadPGDrift queries connector_asset_hashes (Postgres) for new and changed
// assets, then enriches each event with type/provider context from ClickHouse.
// DriftSource uses it in place of the ClickHouse-only ReadDrift when a
// Postgres pool is wired. Truncated reflects the Postgres row counts, taken
// before events of non-inventory assets are dropped, and the page ends at the
// newest row a cut query ended on, so dropping events never skips one.
func (r *CHRepo) ReadPGDrift(ctx context.Context, pool pgDriftPool, q DriftQuery) (DriftRead, error) {
	limit, kind := q.Limit, q.Kind
	if limit <= 0 {
		limit = 100
	}
	secs := int(q.Since.Seconds())
	bound := q.bound()

	var events []DriftEvent
	var cuts []DriftKey

	if kind == "" || kind == DriftKindNewAsset {
		qctx, cancel := context.WithTimeout(ctx, pgDriftQueryTimeout)
		defer cancel()
		rows, err := pool.Query(qctx, pgDriftNew, secs, limit, bound.At, bound.AssetID)
		if err != nil {
			return DriftRead{}, fmt.Errorf("ReadPGDrift new: %w", err)
		}
		for rows.Next() {
			var ev DriftEvent
			var detectedAt time.Time
			if err := rows.Scan(&ev.AssetID, &ev.AssetName, &ev.PublicIP, &detectedAt); err != nil {
				rows.Close()
				return DriftRead{}, fmt.Errorf("ReadPGDrift new scan: %w", err)
			}
			ev.Kind = DriftKindNewAsset
			ev.DetectedAt = detectedAt
			events = append(events, ev)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return DriftRead{}, fmt.Errorf("ReadPGDrift new rows: %w", err)
		}
		if len(events) >= limit {
			cuts = append(cuts, keyOf(events[len(events)-1]))
		}
	}

	if clause, ok := pgDriftChangedKind[kind]; ok {
		before := len(events)
		qctx, cancel := context.WithTimeout(ctx, pgDriftQueryTimeout)
		defer cancel()
		rows, err := pool.Query(qctx, fmt.Sprintf(pgDriftChanged, clause), secs, limit, bound.At, bound.AssetID)
		if err != nil {
			return DriftRead{}, fmt.Errorf("ReadPGDrift changed: %w", err)
		}
		for rows.Next() {
			ev := DriftEvent{Kind: DriftKindChanged}
			var prevName, prevIP string
			if err := rows.Scan(
				&ev.AssetID, &ev.AssetName, &ev.PublicIP, &prevName, &prevIP, &ev.DetectedAt,
			); err != nil {
				rows.Close()
				return DriftRead{}, fmt.Errorf("ReadPGDrift changed scan: %w", err)
			}
			classifyHashChange(&ev, prevName, prevIP)
			events = append(events, ev)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return DriftRead{}, fmt.Errorf("ReadPGDrift changed rows: %w", err)
		}
		if len(events)-before >= limit {
			cuts = append(cuts, keyOf(events[len(events)-1]))
		}
	}

	if len(events) == 0 {
		return DriftRead{}, nil
	}

	events, contextFailed := r.enrichAssetContext(ctx, events)
	events, next, truncated := pageDrift(events, cuts, limit)
	if q.WithFindings {
		events = r.enrichWithFindings(ctx, events)
	}
	return DriftRead{Events: events, Truncated: truncated, Next: next, ContextFailed: contextFailed}, nil
}

// enrichAssetContext fills in each event's type/provider/region/account/domain/
// endpoint/private-IP from ClickHouse and drops events whose asset is not
// inventory (applyAssetContext). Best-effort for the feed: a query failure or a
// row that fails to scan is logged and leaves those events' context fields
// blank rather than failing it, since the raw drift events (kind, IDs,
// old/new values) are still useful without it. failed reports it, so a reader
// that counts by account, type or region (DriftSource.Window) refuses the read
// instead of counting blanks.
func (r *CHRepo) enrichAssetContext(ctx context.Context, events []DriftEvent) (_ []DriftEvent, failed bool) {
	ids := make([]string, len(events))
	for i, ev := range events {
		ids[i] = ev.AssetID
	}
	placeholders, args := dbutil.CHIn(ids)
	query := fmt.Sprintf(pgAssetContext, placeholders)
	ctxMap := make(map[string]assetCtx, len(ids))
	var scanFailures int
	if err := r.ch.Select(ctx, func(chRows driver.Rows) error {
		for chRows.Next() {
			var id string
			var ac assetCtx
			if err := chRows.Scan(&id, &ac.inventory, &ac.assetType, &ac.provider, &ac.accountID, &ac.region, &ac.domain, &ac.endpoint, &ac.privateIP, &ac.createdRaw, &ac.createdSource); err != nil {
				scanFailures++
				continue
			}
			ctxMap[id] = ac
		}
		return nil
	}, query, args...); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("drift: asset context enrichment query failed")
		failed = true
	} else if scanFailures > 0 {
		log.FromContext(ctx).Warn().Int("scan_failures", scanFailures).
			Msg("drift: asset context enrichment dropped rows that failed to scan")
		failed = true
	}

	return applyAssetContext(events, ctxMap), failed
}

// applyAssetContext copies each event's ClickHouse context onto it and drops
// the events whose asset is not inventory (a dead ephemeral resource or an IaC
// declaration). An event with no context row is kept: the lookup failed or the
// asset has no ClickHouse row, and neither says it is not inventory.
func applyAssetContext(events []DriftEvent, ctxMap map[string]assetCtx) []DriftEvent {
	kept := events[:0]
	for _, ev := range events {
		ac, ok := ctxMap[ev.AssetID]
		if !ok {
			kept = append(kept, ev)
			continue
		}
		if ac.inventory == 0 {
			continue
		}
		ev.AssetType = ac.assetType
		if ev.ImageTagMoved() {
			ev.Field = DriftFieldImageTag
		}
		ev.Provider = ac.provider
		ev.AccountID = ac.accountID
		ev.Region = ac.region
		if ev.Domain == "" {
			ev.Domain = ac.domain
		}
		if ev.Endpoint == "" {
			ev.Endpoint = ac.endpoint
		}
		if ev.PrivateIP == "" {
			ev.PrivateIP = ac.privateIP
		}
		// Only a first sighting is explained by its creation time, as on the
		// ClickHouse feed, whose exposure events carry none.
		if ev.Kind == DriftKindNewAsset {
			ev.CreatedAt = parseCreatedAt(ac.createdRaw)
			ev.CreatedAtSource = ac.createdSource
		}
		kept = append(kept, ev)
	}
	return kept
}

// pgDriftPool is the narrow pool interface ReadPGDrift needs.
// *pgxpool.Pool satisfies it; the interface keeps the asset package free of a
// hard dependency on pgxpool in non-integration paths.
type pgDriftPool interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}
