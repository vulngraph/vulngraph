-- +goose Up
-- The Assets page search matches an address, an address range and a tag
-- through these indexes; the primary key (type, id) prunes none of them.
-- idx_ip_tokens holds each address of a row (private_ip, public_ip) and, for
-- an IPv4 address, its /24, /16 and /8 prefixes ("10.1.2.", "10.1.", "10."),
-- so an exact address or a CIDR of /8 or narrower is one bloom-filter probe
-- before the exact range check. idx_tag_pairs holds "key=value" per tag and
-- idx_tag_keys the keys. The expressions are pinned to the queries that use
-- them by asset.TestSearchIndexExpressionsMatchMigration: an index is only
-- used when the query names the identical expression. idx_ip_tokens spells
-- each column out rather than mapping a lambda over both: the index analysis
-- did not match the lambda form, and the probe read every granule.
ALTER TABLE assets ADD INDEX IF NOT EXISTS idx_ip_tokens arrayConcat(if(isIPv4String(private_ip), [private_ip, concat(arrayStringConcat(arraySlice(splitByChar('.', private_ip), 1, 3), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', private_ip), 1, 2), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', private_ip), 1, 1), '.'), '.')], [lower(private_ip)]), if(isIPv4String(public_ip), [public_ip, concat(arrayStringConcat(arraySlice(splitByChar('.', public_ip), 1, 3), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', public_ip), 1, 2), '.'), '.'), concat(arrayStringConcat(arraySlice(splitByChar('.', public_ip), 1, 1), '.'), '.')], [lower(public_ip)])) TYPE bloom_filter GRANULARITY 1;
ALTER TABLE assets ADD INDEX IF NOT EXISTS idx_tag_pairs arrayMap((k, v) -> concat(k, '=', v), mapKeys(tags), mapValues(tags)) TYPE bloom_filter GRANULARITY 1;
ALTER TABLE assets ADD INDEX IF NOT EXISTS idx_tag_keys mapKeys(tags) TYPE bloom_filter GRANULARITY 1;
ALTER TABLE assets MATERIALIZE INDEX idx_ip_tokens SETTINGS mutations_sync = 1;
ALTER TABLE assets MATERIALIZE INDEX idx_tag_pairs SETTINGS mutations_sync = 1;
ALTER TABLE assets MATERIALIZE INDEX idx_tag_keys SETTINGS mutations_sync = 1;

-- +goose Down
ALTER TABLE assets DROP INDEX IF EXISTS idx_tag_keys;
ALTER TABLE assets DROP INDEX IF EXISTS idx_tag_pairs;
ALTER TABLE assets DROP INDEX IF EXISTS idx_ip_tokens;
