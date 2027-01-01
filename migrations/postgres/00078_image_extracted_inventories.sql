-- +goose Up
CREATE TABLE image_extracted_inventories (
    digest TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    payload_gz BYTEA NOT NULL,
    extracted_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX image_extracted_inventories_extracted_at_idx ON image_extracted_inventories (extracted_at);

-- +goose Down
DROP TABLE image_extracted_inventories;
