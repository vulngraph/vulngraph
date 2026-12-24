-- +goose Up
-- Why the connector's last sync finished partial, when a budget alone explains
-- it: 'budget' (the collection's time budget, a per-sweep read budget or the
-- provider's rate limit ran out, and the sweep read some scopes in full) or
-- 'unreachable' (AWS regions the collector's network could not reach). Empty
-- when the sync was complete, failed, or partial for anything else: a
-- permission gap, a failed read, or a cause nobody classified, which is never
-- read as a budget.
ALTER TABLE connectors ADD COLUMN partial_cause text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE connectors DROP COLUMN partial_cause;
