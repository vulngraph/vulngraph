package graphstore

// ladybug_unwind.go — the Ladybug statements that are not reads: the schema
// DDL, row-at-a-time UNWIND writes, and the sentinel nodes.

import (
	"context"
	"fmt"
	"time"

	ladybug "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

func applySchema(conn *ladybug.Connection, version string) error {
	// Drop all tables before recreating — ensures column changes (e.g. new IamRole
	// fields) take effect. IF EXISTS makes this a no-op on a fresh database.
	for _, stmt := range splitDDL(dropDDL) {
		res, err := conn.Query(stmt)
		if err != nil {
			return fmt.Errorf("applySchema drop %s: %w", stmt[:minLen(40, len(stmt))], err)
		}
		res.Close()
	}
	for _, stmt := range splitDDL(schemaDDL) {
		res, err := conn.Query(stmt)
		if err != nil {
			return fmt.Errorf("applySchema %s: %w", stmt[:minLen(40, len(stmt))], err)
		}
		res.Close()
	}
	res, err := conn.Query(fmt.Sprintf(
		`CREATE (:_SchemaMeta {id: 'schema', version: '%s', built_at: '%s'})`,
		version, time.Now().UTC().Format(time.RFC3339),
	))
	if err != nil {
		return fmt.Errorf("applySchema: version insert: %w", err)
	}
	res.Close()
	return nil
}

// unwindBatchSize is the max rows per UNWIND execution. Ladybug holds the full
// list in memory during execution; 5k rows keeps peak RSS low while still
// eliminating per-row CGO overhead (vs one Prepare per row).
const unwindBatchSize = 5000

// unwindInsert prepares once and executes in batches of unwindBatchSize.
// Returns total rows successfully queued (Ladybug skips individual MATCH failures
// silently; only a Prepare/Execute structural error is returned).
func unwindInsert(conn *ladybug.Connection, query string, rows []map[string]any) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	prepared, err := conn.Prepare(query)
	if err != nil {
		return 0, fmt.Errorf("unwindInsert prepare: %w", err)
	}
	defer prepared.Close()

	total := 0
	for i := 0; i < len(rows); i += unwindBatchSize {
		end := min(i+unwindBatchSize, len(rows))
		batch := rows[i:end]
		rowList := make([]any, len(batch))
		for j, r := range batch {
			rowList[j] = r
		}
		res, err := conn.Execute(prepared, map[string]any{"rows": rowList})
		if err != nil {
			return total, fmt.Errorf("unwindInsert execute batch %d: %w", i/unwindBatchSize, err)
		}
		res.Close()
		total += len(batch)
	}
	return total, nil
}

// bulkSync loads nodes+edges into the (empty) write connection via per-row
// UNWIND…MATCH…CREATE. Retained for tests and as a reference loader; production
// rebuilds use loadGraph. Both share buildNodeRows/buildEdgeRows.
func bulkSync(ctx context.Context, conn *ladybug.Connection, assets []asset.Asset, edges []asset.Edge, sigByResource map[string]NodeSignals) error {
	logger := log.FromContext(ctx)

	// Test/reference loader: assume a complete reach edge set (production goes
	// through loadGraph, which receives the real flag).
	byLabel := buildNodeRows(assets, edges, sigByResource, true)
	inserted := 0
	for label, rows := range byLabel {
		n, err := unwindInsert(conn, nodeUnwindQ[label], rows)
		if err != nil {
			logger.Warn().Err(err).Str("label", label).Msg("graphstore: node unwind failed")
		}
		inserted += n
	}

	if err := seedSentinels(conn, 0, 0); err != nil {
		logger.Warn().Err(err).Msg("graphstore: sentinel seed")
	}

	byRel := buildEdgeRows(edges)
	edgeCount := 0
	for relTable, rr := range byRel {
		n, err := unwindInsert(conn, edgeUnwindQ[relTable], rr.rows)
		if err != nil {
			logger.Warn().Err(err).Str("rel", relTable).Msg("graphstore: edge unwind failed")
		}
		edgeCount += n
	}

	logger.Info().Int("nodes", inserted).Int("edges", edgeCount).Msg("graphstore: bulk sync complete")
	return nil
}

// seedSentinels creates the synthetic nodes that edges MATCH against: the
// internet exposure target, the wildcard-secret target, and the DSPM DataClass
// classification targets. The two scores preserve post-BFS values when those
// Asset IDs were supplied by the source. Absent/unboosted sentinels stay zero.
// Idempotent (MERGE / fresh-DB CREATE).
func seedSentinels(conn *ladybug.Connection, internetScore, secretScore uint8) error {
	if res, err := conn.Query(fmt.Sprintf(
		`MERGE (n:Asset {id: '%s'}) `+
			`SET n.name = '%s', n.type = 'internet', n.provider = '', `+
			`n.region = '', n.account_id = '', n.score = %d`, InternetNodeID, InternetNodeID, internetScore)); err != nil {
		return fmt.Errorf("internet sentinel: %w", err)
	} else {
		res.Close()
	}

	if res, err := conn.Query(fmt.Sprintf(
		`MERGE (n:Asset {id: '%s'}) `+
			`SET n.name = 'all secrets (wildcard)', n.type = '%s', n.provider = '', `+
			`n.region = '', n.account_id = '', n.score = %d`, secretWildcardID, secretWildcardType, secretScore)); err != nil {
		return fmt.Errorf("secret-wildcard sentinel: %w", err)
	} else {
		res.Close()
	}

	rows := make([]map[string]any, len(dataClassSentinelIDs))
	for i, id := range dataClassSentinelIDs {
		rows[i] = map[string]any{"id": id, "classification": id[len("dataclass:"):]}
	}
	if _, err := unwindInsert(conn, nodeUnwindQ[NodeDataClass], rows); err != nil {
		return fmt.Errorf("dataclass sentinels: %w", err)
	}
	return nil
}

func minLen(a, b int) int {
	if a < b {
		return a
	}
	return b
}
