-- Manual query fixture only. Use an EMPTY, isolated, migrated database.
-- This seeds derived outputs; it does not measure production enrichment.
SELECT throwIf(count() != 0, 'findings must be empty') FROM findings;
SELECT throwIf(count() != 0, 'finding_enrichment must be empty') FROM finding_enrichment;
SELECT throwIf(count() != 0, 'graph_edges must be empty') FROM graph_edges;
SYSTEM STOP MERGES findings;
SYSTEM STOP MERGES finding_enrichment;
SYSTEM STOP MERGES graph_edges;
INSERT INTO findings
    (id, source, type, severity, resource_id, check_id, synced_at, detected_at)
SELECT concat('rollup-finding-', leftPad(toString(number), 8, '0')),
    'cspm', 'nuclei', 'high',
    concat('rollup-resource-', leftPad(toString(intDiv(number, 20)), 7, '0')),
    '', now(), now()
FROM numbers(20000000)
SETTINGS max_threads=2, max_memory_usage=2147483648, max_execution_time=90;
INSERT INTO finding_enrichment (id, score, known_exploited, enriched_at)
SELECT id, toUInt8(40), toUInt8(0), now64(3) FROM findings
SETTINGS max_threads=2, max_memory_usage=2147483648, max_execution_time=90;
