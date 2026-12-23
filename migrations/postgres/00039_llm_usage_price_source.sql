-- +goose Up
-- Whether a call was charged at the built-in default price because the price
-- table had no price for its model. NULL for calls recorded before this column
-- existed: their price source is unknown, never assumed to be the table.
ALTER TABLE llm_usage ADD COLUMN default_priced boolean;

-- +goose Down
ALTER TABLE llm_usage DROP COLUMN default_priced;
