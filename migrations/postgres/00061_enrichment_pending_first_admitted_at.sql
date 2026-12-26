-- +goose Up
-- When a pending enrichment was first admitted, so the queue-metrics publisher
-- can report how long the oldest pending work has waited (the autoscaling
-- latency signal). A re-admission keeps it (UpsertPendingEnrichmentBatch), so
-- a finding invalidated again while it waits never reads as fresh.
--
-- now() is a stable default, so PostgreSQL 11+ adds the column without
-- rewriting the table: every row already pending gets this migration's
-- transaction time. For those rows the age is a lower bound until they drain
-- (minutes on a healthy queue); rows admitted afterwards are exact.
ALTER TABLE enrichment_pending ADD COLUMN IF NOT EXISTS first_admitted_at timestamptz NOT NULL DEFAULT now();

-- +goose Down
ALTER TABLE enrichment_pending DROP COLUMN IF EXISTS first_admitted_at;
