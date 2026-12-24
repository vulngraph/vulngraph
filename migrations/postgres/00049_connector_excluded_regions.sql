-- +goose Up
-- The AWS regions the connector's last successful sync left out of its
-- collection on purpose, as a known coverage gap rather than a partial sync:
-- excluded_regions are the regions an admin dropped (the excluded_regions
-- config key); unreachable_regions are the regions excluded as unreachable,
-- never read in full and still unreachable from the collector's network more
-- than 24h after the connector was added. Posture names both in its scope
-- statement, so a control that passes over the rest never reads as covering
-- them.
ALTER TABLE connectors ADD COLUMN excluded_regions text[] NOT NULL DEFAULT '{}';
ALTER TABLE connectors ADD COLUMN unreachable_regions text[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE connectors DROP COLUMN unreachable_regions;
ALTER TABLE connectors DROP COLUMN excluded_regions;
