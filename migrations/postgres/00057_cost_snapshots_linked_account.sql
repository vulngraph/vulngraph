-- +goose Up
-- Cost snapshots are keyed by the AWS account the spend belongs to, not only
-- by the connector that read it: an organization's management account answers
-- Cost Explorer for every member, so one connector stores many accounts and
-- the same account can be read by two connectors. `metric` names the Cost
-- Explorer basis a row was collected on; readers use only the current one, so
-- rows from the earlier basis (unblended cost of usage records) never mix into
-- a total. The period_date index serves the summary's bounded window read.
ALTER TABLE cost_snapshots
    ADD COLUMN metric text NOT NULL DEFAULT 'unblended_usage';

ALTER TABLE cost_snapshots
    DROP CONSTRAINT cost_snapshots_connector_id_service_period_date_key;

ALTER TABLE cost_snapshots
    ADD CONSTRAINT cost_snapshots_connector_account_service_period_key
        UNIQUE (connector_id, account_id, service, period_date);

CREATE INDEX cost_snapshots_period ON cost_snapshots (period_date);

-- +goose Down
DROP INDEX cost_snapshots_period;

ALTER TABLE cost_snapshots
    DROP CONSTRAINT cost_snapshots_connector_account_service_period_key;

DELETE FROM cost_snapshots a
USING cost_snapshots b
WHERE a.connector_id = b.connector_id AND a.service = b.service
  AND a.period_date = b.period_date AND a.id < b.id;

ALTER TABLE cost_snapshots
    ADD CONSTRAINT cost_snapshots_connector_id_service_period_date_key
        UNIQUE (connector_id, service, period_date);

ALTER TABLE cost_snapshots DROP COLUMN metric;
