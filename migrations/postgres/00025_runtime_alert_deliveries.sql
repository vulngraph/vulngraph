-- +goose Up
-- Runtime alerts that reached the alert channels (ADR 103). A promoted runtime
-- event is stored as an alert-only finding in ClickHouse and announced by a
-- River job; this row is what tells the job, and the sweep that re-finds an
-- alert whose job was lost, that it was sent. Rows older than the sweep's
-- window are pruned by the sweep.
CREATE TABLE runtime_alert_deliveries (
    finding_id   text        PRIMARY KEY,
    delivered_at timestamptz NOT NULL
);

CREATE INDEX runtime_alert_deliveries_delivered_at_idx ON runtime_alert_deliveries (delivered_at);

-- +goose Down
DROP TABLE runtime_alert_deliveries;
