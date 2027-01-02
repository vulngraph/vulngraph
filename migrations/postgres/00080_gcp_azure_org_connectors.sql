-- +goose Up
ALTER TABLE connectors DROP CONSTRAINT connectors_type_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_type_check CHECK (type IN ('aws', 'aws_org', 'gcp', 'gcp_org', 'github', 'kubernetes', 'azure', 'azure_tenant', 'okta', 'google_workspace', 'demo', 'cloudflare', 'oci'));

-- +goose Down
ALTER TABLE connectors DROP CONSTRAINT connectors_type_check;
ALTER TABLE connectors ADD CONSTRAINT connectors_type_check CHECK (type IN ('aws', 'aws_org', 'gcp', 'github', 'kubernetes', 'azure', 'okta', 'google_workspace', 'demo', 'cloudflare', 'oci'));
