-- +goose Up
-- The account a stored asset hash was collected from. A completeness claim
-- proves one account's listing (an AWS connector repointed at another account,
-- or one account of an organization connector), so a stored row is a deletion
-- candidate only under a claim for its own account. '' is unknown: a row
-- written before this column matches no account-scoped claim until the next
-- sync rewrites it with its account.
ALTER TABLE connector_asset_hashes
    ADD COLUMN account_id text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE connector_asset_hashes
    DROP COLUMN account_id;
