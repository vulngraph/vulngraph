-- name: DeliveredRuntimeAlerts :many
SELECT finding_id FROM runtime_alert_deliveries WHERE finding_id = ANY(@finding_ids::text[]);

-- name: RecordRuntimeAlertDelivery :exec
INSERT INTO runtime_alert_deliveries (finding_id, delivered_at)
VALUES (@finding_id::text, @delivered_at::timestamptz)
ON CONFLICT (finding_id) DO NOTHING;

-- name: PruneRuntimeAlertDeliveries :exec
DELETE FROM runtime_alert_deliveries WHERE delivered_at < @cutoff::timestamptz;
