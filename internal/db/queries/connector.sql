-- name: CreateConnector :one
INSERT INTO connectors (type, name, config_enc, enabled, event_source)
VALUES ($1, $2, $3, $4, $5)
RETURNING *;

-- name: GetConnector :one
SELECT * FROM connectors WHERE id = $1;

-- name: ListConnectors :many
SELECT * FROM connectors ORDER BY type, name;

-- name: ListEnabledConnectors :many
SELECT * FROM connectors WHERE enabled = true ORDER BY type, name;

-- name: UpdateConnectorConfig :exec
UPDATE connectors SET config_enc = $2, updated_at = now() WHERE id = $1;

-- name: ResealConnectorConfig :execrows
UPDATE connectors SET config_enc = sqlc.arg(new_config_enc), updated_at = now()
WHERE id = sqlc.arg(id) AND config_enc = sqlc.arg(old_config_enc);

-- name: SetConnectorEnabled :exec
UPDATE connectors SET enabled = $2, updated_at = now() WHERE id = $1;

-- name: SetConnectorMode :one
-- Returns the mode the row held before this write. The FOR UPDATE subquery
-- reads it under the row lock the update takes, so a concurrent change cannot
-- slip between the read and the write.
UPDATE connectors c SET mode = sqlc.arg(mode), updated_at = now()
FROM (SELECT p.id, p.mode FROM connectors p WHERE p.id = sqlc.arg(id) FOR UPDATE) AS prev
WHERE c.id = prev.id
RETURNING prev.mode AS previous_mode;

-- name: SetConnectorEnvironment :one
-- Returns the declaration the row held before this write, read under the row
-- lock the update takes, so the audit row's before value is exact.
UPDATE connectors c SET environment = sqlc.arg(environment),
    account_environments = sqlc.arg(account_environments), updated_at = now()
FROM (SELECT p.id, p.environment, p.account_environments FROM connectors p WHERE p.id = sqlc.arg(id) FOR UPDATE) AS prev
WHERE c.id = prev.id
RETURNING prev.environment AS previous_environment, prev.account_environments AS previous_account_environments;

-- name: SetConnectorSyncResult :exec
-- last_success_at is advanced only on a successful sync: callers pass the sync
-- time as @last_success_at on success and NULL on failure, so COALESCE keeps the
-- prior success timestamp when the latest attempt errored.
--
-- sync_streak increments on a clean, complete, non-backfill sync (the caller's
-- clean_no_op) and resets to 0 on anything else — a real change, a partial
-- collection, a check-registry backfill, or an outright failure. See
-- internal/jobs/enqueue.go's backoffInterval for how the streak throttles the
-- periodic sync sweep.
--
-- partial_streak increments whenever this sync was Partial (some best-effort
-- collector skipped) and resets to 0 the moment one completes non-Partial —
-- independent of last_success_at, which advances on ANY runErr==nil result.
-- See Connector.PartiallyStale.
--
-- partial_cause is why this sync was partial when a budget alone explains it
-- ('budget' or 'unreachable'), empty otherwise. See Connector.PartialCause.
--
-- An 'interrupted' sync (the worker's shutdown cut it off) keeps the partial
-- streak and cause: it read nothing new about them. It keeps the note that
-- explains them too, after the shutdown text ("; the last finished sync
-- noted: ..."), so the reason a connector is partial stays visible while it
-- reads interrupted, and through repeated interruptions. It never replaces a real
-- error: a prior 'error' that is not itself a repeated interruption keeps its
-- status and text, so an AccessDenied is not hidden behind "retrying". A
-- second interruption in a row, or any later one while the status is the
-- repeated-interruption error, is stored as 'error', so a sync that never
-- gets to finish surfaces and stays surfaced (connector.InterruptedRepeatedly).
UPDATE connectors
SET sync_status = CASE
        WHEN sqlc.arg('sync_status')::text <> 'interrupted' THEN sqlc.arg('sync_status')::text
        WHEN sync_status IN ('interrupted', 'error') THEN 'error'
        ELSE 'interrupted' END,
    sync_error = CASE
        WHEN sqlc.arg('sync_status')::text <> 'interrupted' THEN sqlc.arg('sync_error')::text
        WHEN sync_status = 'error' AND sync_error NOT LIKE 'interrupted by worker shutdowns in a row%' THEN sync_error
        WHEN sync_status IN ('interrupted', 'error')
            THEN 'interrupted by worker shutdowns in a row, so no sync has finished since the last success: ' || sqlc.arg('sync_error')::text
                || COALESCE(substring(sync_error from '; the last finished sync noted: .*$'), '')
        WHEN sync_error <> '' THEN sqlc.arg('sync_error')::text || '; the last finished sync noted: ' || sync_error
        ELSE sqlc.arg('sync_error')::text END,
    last_synced_at = sqlc.arg('last_synced_at'),
    last_success_at = COALESCE(sqlc.narg('last_success_at'), last_success_at),
    sync_streak = CASE WHEN sqlc.arg('clean_no_op')::boolean THEN sync_streak + 1 ELSE 0 END,
    partial_streak = CASE WHEN sqlc.arg('sync_status')::text = 'interrupted' THEN partial_streak
        WHEN sqlc.arg('partial')::boolean THEN partial_streak + 1 ELSE 0 END,
    partial_cause = CASE WHEN sqlc.arg('sync_status')::text = 'interrupted' THEN partial_cause ELSE sqlc.arg('partial_cause') END,
    scope_run_deferrals = 0,
    updated_at = now()
WHERE id = sqlc.arg('id');

-- name: NoteConnectorScopeRunDeferred :exec
-- A split sync run ended with no scope job run (ADR 117): a deferral, not a
-- sync outcome, so status, streaks and times are left alone. The note says
-- so, how many runs in a row, and keeps what the last finished sync noted.
UPDATE connectors
SET sync_error = sqlc.arg('note')::text || ' (' || (scope_run_deferrals + 1)::text || ' in a row)' ||
        COALESCE(substring(sync_error from '; the last finished sync noted: .*$'),
            CASE WHEN scope_run_deferrals > 0 OR sync_error = '' THEN ''
                ELSE '; the last finished sync noted: ' || sync_error END),
    scope_run_deferrals = scope_run_deferrals + 1,
    updated_at = now()
WHERE id = sqlc.arg('id');

-- name: SetConnectorExcludedRegions :exec
-- The regions the last successful sync left out as a known coverage gap: an
-- admin's excluded_regions and the regions excluded as unreachable.
UPDATE connectors
SET excluded_regions = sqlc.arg('excluded_regions')::text[],
    unreachable_regions = sqlc.arg('unreachable_regions')::text[]
WHERE id = sqlc.arg('id');

-- name: SetConnectorNotOffered :exec
-- The reads the connector's collector found not offered where it looked,
-- each "<region>/<what>" (Connector.NotOffered).
UPDATE connectors
SET not_offered = sqlc.arg('not_offered')::text[]
WHERE id = sqlc.arg('id');

-- name: SetConnectorSyncFingerprint :exec
-- Update the connector-level content fingerprint after a successful sync.
UPDATE connectors SET sync_fingerprint = $2, updated_at = now() WHERE id = $1;

-- name: DeleteConnector :execrows
DELETE FROM connectors WHERE id = $1;

-- name: GetConnectorAssetHashes :many
SELECT asset_id, hash, asset_type, region, account_id FROM connector_asset_hashes WHERE connector_id = $1;

-- name: SetAssetHashAccounts :exec
-- Fills the account of hash rows stored before it was recorded (an empty
-- account_id, migration 00055). Only an unknown account is ever filled: a row
-- that names one keeps it.
UPDATE connector_asset_hashes AS h
SET account_id = v.account_id
FROM (SELECT unnest(@asset_ids::text[]) AS asset_id, unnest(@account_ids::text[]) AS account_id) AS v
WHERE h.connector_id = @connector_id AND h.asset_id = v.asset_id
  AND h.account_id = '' AND v.account_id <> '';

-- name: DeleteConnectorAssetHashes :exec
DELETE FROM connector_asset_hashes
WHERE connector_id = $1 AND asset_id = ANY($2::text[]);

-- name: RecordAssetDeletions :many
-- Records the sync's proven deletions. Called with exactly
-- the ids whose hashes the same complete sweep deleted.
INSERT INTO asset_deletions (asset_id, connector_id, deleted_at)
SELECT candidate.asset_id, @connector_id, @deleted_at
FROM unnest(@asset_ids::text[]) AS candidate(asset_id)
WHERE NOT EXISTS (
    SELECT 1 FROM connector_asset_hashes AS owner
    WHERE owner.asset_id = candidate.asset_id AND owner.connector_id::text <> @connector_id
)
ON CONFLICT (asset_id) DO UPDATE
    SET connector_id = EXCLUDED.connector_id, deleted_at = EXCLUDED.deleted_at, retired_at = NULL, kubernetes_scope_unverified = false
-- Recheck authority when replacing an old proof: the ordinary difference
-- owns an asset hash, whereas hashless recovery requires the same live owner.
WHERE NOT asset_deletions.kubernetes_scope_unverified OR EXISTS (
    SELECT 1 FROM connector_asset_hashes h
    WHERE h.asset_id = EXCLUDED.asset_id AND h.connector_id::text = EXCLUDED.connector_id
) OR (asset_deletions.connector_id = EXCLUDED.connector_id AND EXISTS (
    SELECT 1 FROM kubernetes_inventory_scopes k
    WHERE k.connector_id::text = EXCLUDED.connector_id AND k.kube_system_uid <> ''
      AND starts_with(EXCLUDED.asset_id, k.scope || '/pod/')
      AND substring(EXCLUDED.asset_id FROM length(k.scope) + 6) ~ '^[^/]+/[^/]+$'
))
RETURNING asset_id;

-- name: PruneAssetDeletions :execrows
-- Drops deletion records older than the asset rows they describe can live
-- (the ClickHouse assets TTL is last_seen + 180 days).
DELETE FROM asset_deletions WHERE deleted_at < @cutoff;

-- name: GetAssetDeletions :many
SELECT d.asset_id, d.deleted_at FROM asset_deletions AS d
WHERE NOT d.kubernetes_scope_unverified AND d.asset_id = ANY(@asset_ids::text[])
AND NOT EXISTS (
    SELECT 1 FROM connector_asset_hashes AS owner
    WHERE owner.asset_id = d.asset_id AND owner.connector_id::text <> d.connector_id
);

-- name: PendingAssetRetirements :many
SELECT d.asset_id, d.deleted_at FROM asset_deletions AS d
WHERE d.retired_at IS NULL AND NOT d.kubernetes_scope_unverified
AND NOT EXISTS (
    SELECT 1 FROM connector_asset_hashes AS owner WHERE owner.asset_id = d.asset_id
)
ORDER BY d.deleted_at, d.asset_id
LIMIT @batch_size;

-- name: CompleteAssetRetirements :exec
UPDATE asset_deletions SET retired_at = now()
WHERE (asset_id, deleted_at) IN (
    SELECT unnest(@asset_ids::text[]), unnest(@deleted_ats::timestamptz[])
);

-- name: RecordProvenCapability :exec
-- Idempotent by design: ON CONFLICT DO NOTHING, because proof is monotonic
-- — a capability already proven stays proven, and
-- re-recording it must never reset first_proven_at or error.
INSERT INTO connector_proven_capabilities (connector_id, capability, first_proven_at)
VALUES ($1, $2, $3)
ON CONFLICT (connector_id, capability) DO NOTHING;

-- name: ListProvenCapabilities :many
SELECT capability FROM connector_proven_capabilities WHERE connector_id = $1;


-- name: ListConnectorsCollectingAsset :many
-- The enabled connectors whose sync currently collects this asset — the
-- record of which credentials can reach it (rows leave when the sync stops
-- seeing the asset).
SELECT h.connector_id FROM connector_asset_hashes h
JOIN connectors c ON c.id = h.connector_id
WHERE h.asset_id = $1 AND c.enabled
ORDER BY h.connector_id;

-- name: ListAWSOrgAccounts :many
-- The org connector's discovered accounts, joined with each child connector's
-- health so the UI can show both in one read.
SELECT a.org_connector_id, a.account_id, a.name, a.email, a.aws_state, a.ou_path,
       a.status, a.status_detail, COALESCE(a.child_connector_id::text, '')::text AS child_connector_id,
       a.first_seen_at, a.last_seen_at, a.status_changed_at,
       c.enabled AS child_enabled, c.sync_status AS child_sync_status,
       c.sync_error AS child_sync_error, c.last_success_at AS child_last_success_at,
       c.created_at AS child_created_at, c.partial_streak AS child_partial_streak,
       c.partial_cause AS child_partial_cause
FROM aws_org_accounts a
LEFT JOIN connectors c ON c.id = a.child_connector_id
WHERE a.org_connector_id = $1
ORDER BY a.account_id;

-- name: GetAWSOrgAccountName :one
-- The name AWS Organizations lists for one discovered account.
SELECT name FROM aws_org_accounts WHERE org_connector_id = $1 AND account_id = $2;

-- name: UpsertAWSOrgAccount :exec
-- status_changed_at moves only when the status does; last_seen_at is the
-- caller's (the last discovery that listed the account).
INSERT INTO aws_org_accounts
    (org_connector_id, account_id, name, email, aws_state, ou_path, status, status_detail,
     child_connector_id, first_seen_at, last_seen_at, status_changed_at)
VALUES (@org_connector_id, @account_id, @name, @email, @aws_state, @ou_path, @status, @status_detail,
        NULLIF(@child_connector_id::text, '')::uuid, @seen_at, @last_seen_at, @seen_at)
ON CONFLICT (org_connector_id, account_id) DO UPDATE SET
    name               = EXCLUDED.name,
    email              = EXCLUDED.email,
    aws_state          = EXCLUDED.aws_state,
    ou_path            = EXCLUDED.ou_path,
    status_detail      = EXCLUDED.status_detail,
    child_connector_id = EXCLUDED.child_connector_id,
    last_seen_at       = EXCLUDED.last_seen_at,
    status_changed_at  = CASE WHEN aws_org_accounts.status <> EXCLUDED.status
                              THEN EXCLUDED.status_changed_at
                              ELSE aws_org_accounts.status_changed_at END,
    status             = EXCLUDED.status;

-- name: UpsertAWSOrgAccounts :exec
-- status_changed_at moves only when the status does; last_seen_at is the
-- caller's (the last discovery that listed the account).
INSERT INTO aws_org_accounts
    (org_connector_id, account_id, name, email, aws_state, ou_path, status, status_detail,
     child_connector_id, first_seen_at, last_seen_at, status_changed_at)
SELECT @org_connector_id, unnest(@account_ids::text[]), unnest(@names::text[]), unnest(@emails::text[]),
       unnest(@aws_states::text[]), unnest(@ou_paths::text[]), unnest(@statuses::text[]), unnest(@status_details::text[]),
       NULLIF(unnest(@child_ids::text[]), '')::uuid, @seen_at, unnest(@last_seen_ats::timestamptz[]), @seen_at
ON CONFLICT (org_connector_id, account_id) DO UPDATE SET
    name               = EXCLUDED.name,
    email              = EXCLUDED.email,
    aws_state          = EXCLUDED.aws_state,
    ou_path            = EXCLUDED.ou_path,
    status_detail      = EXCLUDED.status_detail,
    child_connector_id = EXCLUDED.child_connector_id,
    last_seen_at       = EXCLUDED.last_seen_at,
    status_changed_at  = CASE WHEN aws_org_accounts.status <> EXCLUDED.status
                              THEN EXCLUDED.status_changed_at
                              ELSE aws_org_accounts.status_changed_at END,
    status             = EXCLUDED.status;

-- name: DisableAWSOrgChildren :exec
-- Disables (never deletes) every child of an org connector. Run in the same
-- transaction as the org connector's delete, so no child is left enabled with
-- no org to resolve its credentials from.
UPDATE connectors SET enabled = false, updated_at = now()
WHERE id IN (SELECT child_connector_id FROM aws_org_accounts
             WHERE org_connector_id = $1 AND child_connector_id IS NOT NULL);

-- name: UnclaimedKubernetesConnectors :many
SELECT c.id, c.config_enc FROM connectors c
WHERE c.type = 'kubernetes' AND NOT EXISTS (
    SELECT 1 FROM kubernetes_inventory_scopes k WHERE k.connector_id = c.id
);

-- name: KubernetesScopeOwner :one
SELECT COALESCE(connector_id::text, '')::text AS owner FROM kubernetes_inventory_scopes WHERE scope = $1;

-- name: ReserveKubernetesScope :execrows
INSERT INTO kubernetes_inventory_scopes(scope, connector_id, legacy_unverified)
SELECT @scope::text, c.id, @legacy_unverified::boolean FROM connectors c WHERE c.id = @connector_id AND c.type = 'kubernetes'
ON CONFLICT(scope) DO UPDATE SET connector_id = EXCLUDED.connector_id
WHERE kubernetes_inventory_scopes.connector_id = EXCLUDED.connector_id
OR (kubernetes_inventory_scopes.connector_id IS NULL AND
    (kubernetes_inventory_scopes.kube_system_uid <> '' OR NOT kubernetes_inventory_scopes.legacy_unverified));

-- name: VerifyKubernetesCluster :execrows
UPDATE kubernetes_inventory_scopes SET kube_system_uid = @uid
WHERE scope = @scope AND connector_id = @connector_id::uuid
AND (kube_system_uid = '' OR kube_system_uid = @uid);

-- name: KubernetesScopes :many
-- Every Kubernetes inventory scope, with the connector that owns it ('' once
-- that connector is deleted) and the kube-system UID its listing verified
-- ('' until one has).
SELECT scope, COALESCE(connector_id::text, '')::text AS connector_id, kube_system_uid
FROM kubernetes_inventory_scopes ORDER BY scope;

-- name: HasKubernetesInventoryScope :one
SELECT EXISTS(SELECT 1 FROM kubernetes_inventory_scopes WHERE connector_id = @connector_id::uuid);

-- name: QuarantinedKubernetesPods :many
-- The original connector must still own the verified scope. Treat its prefix
-- literally (cluster names can contain slashes or LIKE metacharacters).
SELECT d.asset_id FROM kubernetes_inventory_scopes k
JOIN asset_deletions d ON d.connector_id = k.connector_id::text
WHERE k.connector_id = @connector_id::uuid AND k.scope = @scope AND k.kube_system_uid <> ''
  AND d.retired_at IS NULL AND d.kubernetes_scope_unverified
  AND starts_with(d.asset_id, k.scope || '/pod/')
  AND substring(d.asset_id FROM length(k.scope) + 6) ~ '^[^/]+/[^/]+$';

-- name: RecordConnectorScopeReads :exec
-- DISTINCT: a scope named twice would make ON CONFLICT DO UPDATE touch its row
-- twice, which Postgres refuses for the whole statement. GREATEST: a sweep
-- that started earlier but finished later never moves a scope's read back.
INSERT INTO connector_scope_reads (connector_id, scope, read_at)
SELECT DISTINCT @connector_id::uuid, s.scope, @read_at::timestamptz
FROM unnest(@scopes::text[]) AS s(scope)
ON CONFLICT (connector_id, scope) DO UPDATE
SET read_at = GREATEST(connector_scope_reads.read_at, EXCLUDED.read_at);

-- name: ListConnectorScopeReads :many
SELECT scope, read_at FROM connector_scope_reads WHERE connector_id = $1;

-- name: MarkConnectorScopesUnreachable :exec
-- DO NOTHING keeps the first sighting: since is when the run of unreachable
-- sweeps began.
INSERT INTO connector_unreachable_scopes (connector_id, scope, since)
SELECT DISTINCT @connector_id::uuid, s.scope, @since::timestamptz
FROM unnest(@scopes::text[]) AS s(scope)
ON CONFLICT (connector_id, scope) DO NOTHING;

-- name: ClearConnectorScopesUnreachable :exec
DELETE FROM connector_unreachable_scopes
WHERE connector_id = @connector_id::uuid AND scope = ANY(@scopes::text[]);

-- name: ListConnectorUnreachableScopes :many
SELECT scope, since FROM connector_unreachable_scopes WHERE connector_id = $1;

-- name: ListAllConnectorScopeReads :many
-- The oldest @per_connector scope reads of every connector, oldest first, with
-- each connector's total, for the connector list: an installation with
-- thousands of repositories lists only the parts read longest ago.
SELECT connector_id, scope, read_at, total::bigint AS total FROM (
    SELECT connector_id, scope, read_at,
           count(*) OVER (PARTITION BY connector_id) AS total,
           row_number() OVER (PARTITION BY connector_id ORDER BY read_at, scope) AS rn
    FROM connector_scope_reads
) r
WHERE rn <= sqlc.arg(per_connector)::bigint
ORDER BY connector_id, read_at, scope;
