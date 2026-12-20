package clickhouse

import "strings"

// canonicalTable is the definition of one migration-3 table as migrations 1
// and 2 create it, with the version column's type left open. The fresh-install
// path recreates an empty table from this instead of from SHOW CREATE output,
// which a managed service rewrites (engine names, UUID paths).
// TestCanonicalTablesMatchMigrations keeps it identical to the SQL.
type canonicalTable struct {
	name    string
	column  string // version column; its type is the migration target
	columns []string
	body    string // from the column list on, with the @...@ tokens below
	// seed is the INSERT migration 1 runs right after creating the table, and
	// seedWhere matches exactly the row it inserts.
	seed, seedWhere string
}

// Tokens in body: @VER@ is the version column type, @NOW@ the matching
// current-time function, @TTLVER@ the version column as a TTL operand.
func (c canonicalTable) createSQL(target string) string {
	r := strings.NewReplacer("@VER@", target, "@NOW@", nowFunc(target), "@TTLVER@", ttlOperand(c.column, target))
	return "CREATE TABLE " + ident(c.name) + " " + r.Replace(c.body)
}

func nowFunc(target string) string {
	if target == "DateTime" {
		return "now()"
	}
	return "now64(9)"
}

func ttlOperand(column, target string) string {
	if target == "DateTime" {
		return column
	}
	return "toDateTime(" + column + ")"
}

var canonicalTables = []canonicalTable{
	{
		name: "assets", column: "synced_at",
		columns: []string{"id", "name", "type", "provider", "region", "account_id", "endpoint", "public_ip", "private_ip", "domain", "tags", "metadata", "risk_score", "discovered_at", "last_seen", "synced_at", "first_discovered_at"},
		body: `(
    id                  String,
    name                String,
    type                LowCardinality(String),
    provider            LowCardinality(String),
    region              LowCardinality(String),
    account_id          String,
    endpoint            String,
    public_ip           String,
    private_ip          String,
    domain              String,
    tags                Map(String, String),
    metadata            String,
    risk_score          UInt8,
    discovered_at       DateTime,
    last_seen           DateTime,
    synced_at           @VER@,
    first_discovered_at DateTime DEFAULT discovered_at,
    INDEX idx_id id TYPE bloom_filter GRANULARITY 1
)
ENGINE = ReplacingMergeTree(synced_at)
ORDER BY (type, id)
TTL last_seen + INTERVAL 180 DAY`,
	},
	{
		name: "graph_edges", column: "synced_at",
		columns: []string{"src_id", "src_type", "dst_id", "dst_type", "edge_type", "properties", "synced_at"},
		body: `(
    src_id     String,
    src_type   LowCardinality(String),
    dst_id     String,
    dst_type   LowCardinality(String),
    edge_type  LowCardinality(String),
    properties String,
    synced_at  @VER@,
    INDEX idx_dst_id dst_id TYPE bloom_filter(0.001) GRANULARITY 1,
    INDEX idx_edge_type edge_type TYPE set(128) GRANULARITY 1
)
ENGINE = ReplacingMergeTree(synced_at)
ORDER BY (src_id, edge_type, dst_id)
TTL @TTLVER@ + INTERVAL 30 DAY`,
	},
	{
		name: "sync_state", column: "updated_at",
		columns: []string{"key", "version", "updated_at"},
		body: `(
    key        LowCardinality(String),
    version    UInt64,
    updated_at @VER@ DEFAULT @NOW@
)
ENGINE = ReplacingMergeTree(updated_at)
ORDER BY key
TTL @TTLVER@ + INTERVAL 180 DAY`,
		seed:      "INSERT INTO sync_state (key, version) VALUES ('topology_version', 1)",
		seedWhere: "key = 'topology_version' AND version = 1",
	},
	{
		name: "findings", column: "synced_at",
		columns: []string{"id", "source", "type", "severity", "title", "description", "resource_type", "resource_id", "resource_name", "region", "check_id", "template_id", "tags", "remediation", "detected_at", "synced_at", "last_observed_at", "resolved_at", "resolution_reason", "first_detected_at"},
		body: `(
    id                String,
    source            LowCardinality(String),
    type              LowCardinality(String),
    severity          LowCardinality(String),
    title             String,
    description       String,
    resource_type     LowCardinality(String),
    resource_id       String,
    resource_name     String,
    region            LowCardinality(String),
    check_id          String,
    template_id       String,
    tags              Map(String, String),
    remediation       String,
    detected_at       DateTime,
    synced_at         @VER@,
    last_observed_at  DateTime DEFAULT 0,
    resolved_at       DateTime DEFAULT 0,
    resolution_reason LowCardinality(String) DEFAULT '',
    first_detected_at DateTime DEFAULT detected_at,
    INDEX idx_resource_id resource_id TYPE bloom_filter GRANULARITY 1,
    INDEX idx_id id TYPE bloom_filter GRANULARITY 1,
    INDEX idx_check_id check_id TYPE bloom_filter GRANULARITY 1
)
ENGINE = ReplacingMergeTree(synced_at)
ORDER BY (source, id)
TTL @TTLVER@ + INTERVAL 365 DAY`,
	},
	{
		name: "signals", column: "synced_at",
		columns: []string{"id", "finding_id", "asset_id", "source", "score", "severity", "factors", "created_at", "synced_at"},
		body: `(
    id         String,
    finding_id String,
    asset_id   String,
    source     LowCardinality(String),
    score      UInt8,
    severity   LowCardinality(String),
    factors    String,
    created_at DateTime,
    synced_at  @VER@
)
ENGINE = ReplacingMergeTree(synced_at)
ORDER BY (id)
TTL created_at + INTERVAL 365 DAY`,
	},
	{
		name: "beliefs", column: "created_at",
		columns: []string{"finding_id", "resource_id", "claim", "severity", "confidence", "status", "provenance", "evidence", "created_at", "input_fingerprint", "checked_at"},
		body: `(
    finding_id        String,
    resource_id       String,
    claim             String,
    severity          LowCardinality(String),
    confidence        LowCardinality(String),
    status            LowCardinality(String),
    provenance        LowCardinality(String),
    evidence          String,
    created_at        @VER@,
    input_fingerprint String DEFAULT '',
    checked_at        DateTime64(3) DEFAULT toDateTime64(created_at, 3)
)
ENGINE = ReplacingMergeTree(created_at)
ORDER BY (finding_id, provenance)
TTL toDateTime(checked_at) + INTERVAL 90 DAY`,
	},
	{
		name: "phishing_candidates", column: "synced_at",
		columns: []string{"id", "domain", "monitored_domain", "source", "similarity_score", "issuer", "not_before", "not_after", "status", "ai_confidence", "ai_reasoning", "detected_at", "confirmed_by", "confirmed_at", "synced_at", "ai_is_phishing", "triage_source"},
		body: `(
    id               String,
    domain           String,
    monitored_domain String,
    source           String,
    similarity_score Float32,
    issuer           String,
    not_before       DateTime,
    not_after        DateTime,
    status           String  DEFAULT 'pending',
    ai_confidence    Float32 DEFAULT 0,
    ai_reasoning     String  DEFAULT '',
    detected_at      DateTime,
    confirmed_by     String  DEFAULT '',
    confirmed_at     Nullable(DateTime),
    synced_at        @VER@ DEFAULT @NOW@,
    ai_is_phishing   UInt8   DEFAULT 0,
    triage_source    LowCardinality(String) DEFAULT multiIf(
        startsWith(ai_reasoning, 'heuristic'), 'heuristic',
        trimLeft(ai_reasoning) = '' OR startsWith(trimLeft(ai_reasoning), '[auto:'), '',
        'llm')
)
ENGINE = ReplacingMergeTree(synced_at)
ORDER BY (id)
TTL detected_at + INTERVAL 365 DAY`,
	},
}
