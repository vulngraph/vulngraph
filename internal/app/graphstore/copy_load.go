package graphstore

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// ─── The bulk load ──────────────────────────────────────────────────────────────
//
// loadGraph turns the load set into node and rel rows and hands them to the
// engine's GraphLoader. Which rows load is decided here, for every engine: a rel
// row loads only when both endpoints were loaded under the labels its rel table
// declares, replicating UNWIND MATCH's "skip silently when an endpoint is
// absent", and every dropped row is counted by reason (copyStats).

// nodeCSVCols is the CSV header (and value order) per node label. It MUST match
// the schemaDDL column order exactly — COPY maps CSV columns to table columns by
// the HEADER=true header names. Row maps already key on these column names.
var nodeCSVCols = map[string][]string{
	NodeAsset:        {"id", "name", "type", "provider", "region", "account_id", "score", "exposed", "has_kev", "exploitable", "toxic_combo", "max_score", "privesc_count", "internet_hops", "encrypted", "public", "public_tier", "expires_at", "days_until_expiry", "expiring_soon"},
	NodeIamRole:      {"id", "name", "provider", "account_id", "score", "type", "region", "exposed", "has_kev", "exploitable", "toxic_combo", "max_score", "privesc_count", "internet_hops", "trust_entry", "is_admin", "admin_known", "admin_unless_scp"},
	NodeRepo:         {"id", "name", "provider"},
	NodePackage:      {"id", "name", "ecosystem", "version", "score", "has_kev", "exploitable", "cve_id", "epss_score"},
	NodeK8sWorkload:  {"id", "name", "type", "provider", "region", "account_id", "score", "exposed", "has_kev", "exploitable", "toxic_combo", "max_score", "privesc_count", "internet_hops"},
	NodeSubnet:       {"id", "name", "type", "provider", "region", "account_id", "score"},
	NodeDataClass:    {"id", "classification"},
	NodeCloudAccount: {"id", "name", "provider", "account_id"},
	NodeSSOGroup:     {"id", "name", "provider"},
	NodeSSOPermSet:   {"id", "name", "provider", "account_id", "grants_admin"},
}

// relProp names a rel CSV property column and the row-map key it reads from.
// (Some DDL columns differ from the row key, e.g. DnsPointsTo.matched ← "via".)
type relProp struct {
	col    string // CSV header / DDL column name
	rowKey string // key in the byRel row map
}

// relEndpoints records the typed FROM/TO node labels per rel table, used to
// pre-filter edges to existing endpoints (replicating UNWIND MATCH skip).
type relEndpoints struct {
	from string
	to   string
	prop []relProp
}

// engineRelProps overrides the CSV property columns for rel tables whose DDL
// column names differ from the default single {via ← via}. Keys must be Loaded
// rels in the graphschema registry; TestEngineRelSpecMatchesDDL pins every column
// name to its CREATE REL TABLE statement.
var engineRelProps = map[string][]relProp{
	"GitHubAppInstallation":   {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubInstallationGrant": {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubGrantRepository":   {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubWorkflow":          {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubWorkflowToken":     {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubTokenGrant":        {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubTokenRepository":   {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},
	"GitHubWorkflowCall":      {{"evidence", "evidence"}, {"coverage", "coverage"}, {"execution", "execution"}, {"permissions", "permissions"}, {"condition", "condition"}, {"scope", "scope"}},

	"DnsPointsTo": {{"matched", "via"}},
	// RunsImage carries the pod's resolved image reference, not a `via` — the
	// kubernetes collector emits Properties{"image_ref": …}.
	// confirmed is stamped by markConfirmed (confirmed_edges.go), not stored.
	"RunsImage":        {{"image_ref", "image_ref"}, {graphschema.PropConfirmed, graphschema.PropConfirmed}},
	"HoldsImage":       {{"image_ref", "image_ref"}},
	"RunsImageAsset":   {{"image_ref", "image_ref"}, {graphschema.PropConfirmed, graphschema.PropConfirmed}},
	"DeploysTo":        {{"confidence", "confidence"}},
	"DeploysToService": {{"confidence", "confidence"}},
	"FederatedAccess": {
		{"trust_type", "trust_type"}, {"subject", "subject"},
		{"provenance", "provenance"}, {"confidence", "confidence"}, {"workflow_path", "workflow_path"}, {"evidence", "evidence"}, {"execution", "execution"}, {"coverage", "coverage"}, {"condition", "condition"},
	},
	// FederatedAccessK8sWorkload/FederatedAccessAsset are the K8sWorkload- and
	// Asset-sourced splits of federated_access (workload identity, and a human
	// identity federating into a cloud role) — same five properties, different
	// FROM label.
	"FederatedAccessK8sWorkload": {
		{"trust_type", "trust_type"}, {"subject", "subject"},
		{"provenance", "provenance"}, {"confidence", "confidence"}, {"workflow_path", "workflow_path"}, {"evidence", "evidence"}, {"execution", "execution"}, {"coverage", "coverage"}, {"condition", "condition"},
	},
	"FederatedAccessAsset": {
		{"trust_type", "trust_type"}, {"subject", "subject"},
		{"provenance", "provenance"}, {"confidence", "confidence"}, {"workflow_path", "workflow_path"}, {"evidence", "evidence"}, {"execution", "execution"}, {"coverage", "coverage"}, {"condition", "condition"},
	},
	// ContainsData (Asset→DataClass, DSPM classification) is low-volume: bounded
	// by data-storing assets × a handful of DataClass sentinels, not topology.
	// confidence distinguishes an operator-tagged class from a name guess.
	"ContainsData": {{"classification", "classification"}, {"confidence", "confidence"}},
	// SSO graph: Group→PermissionSet assignment and PermissionSet→CloudAccount
	// access grants carry the confidence/provenance shape the Identity Center
	// collector emits (collect/aws/identitycenter.go).
	"AssignedTo":     {{"confidence", "confidence"}, {"provenance", "provenance"}},
	"GrantsAccessTo": {{"confidence", "confidence"}, {"provenance", "provenance"}},
	"GrantsAdmin":    {{"confidence", "confidence"}, {"provenance", "provenance"}},
	// DefinedInK8sWorkload/DefinedInAsset (IaC ownership) carry the same
	// confidence/provenance shape plus a manifest path (the file the
	// K8sManifestOwnership correlate rule anchored the edge to).
	"DefinedInK8sWorkload": {{"confidence", "confidence"}, {"provenance", "provenance"}, {"path", "path"}},
	"DefinedInAsset":       {{"confidence", "confidence"}, {"provenance", "provenance"}, {"path", "path"}},
	// DefinedInIamRole (IAM-role ownership) has no path column, unlike the
	// manifest-sourced ownership edges above.
	"DefinedInIamRole": {{"confidence", "confidence"}, {"provenance", "provenance"}},
	"KeyExposedIn":     {{"confidence", "confidence"}, {"provenance", "provenance"}},
}

// engineRelSpec is the per-rel-table schema for the COPY path. It covers ONLY the
// rel tables loaded into the graph engine — derived from the graphschema registry's Loaded
// flag (each unloaded rel carries a DropReason there). Edges mapping
// to any rel table absent here are skipped at insert time; they remain in the
// Go edge slice for risk computation and the snapshot.
var engineRelSpec = buildEngineRelSpec()

func buildEngineRelSpec() map[string]relEndpoints {
	spec := map[string]relEndpoints{}
	for _, r := range graphschema.LoadedRels() {
		props, ok := engineRelProps[r.Name]
		if !ok {
			props = []relProp{{"via", "via"}}
		}
		spec[r.Name] = relEndpoints{r.From, r.To, props}
	}
	return spec
}

// engineQueryableRelTable reports whether a rel table is loaded into the graph engine. Source
// of truth is engineRelSpec; TestEngineQueryableRelTablesCoverNamedQueries pins it to
// the rel types named_queries.go actually traverses.
func engineQueryableRelTable(relTable string) bool {
	_, ok := engineRelSpec[relTable]
	return ok
}

// expiredEphemeralVerifier checks a batch of candidate ids against the asset
// table and reports which ones are a CONFIRMED corpse — a real asset row that
// fails the ephemeral-liveness gate — rather than a declared-type inference.
// asset.Service.VerifyDepartedAssets implements it outside tests; nil means
// "no verifier available", which loadGraph treats as an empty result (every
// missing ephemeral-typed endpoint reports relRowEndpointAbsent rather than
// relRowEndpointExpired) — never as licence to trust the declared type again.
type expiredEphemeralVerifier func(ctx context.Context, ids []string) (map[string]bool, error)

// loadGraph loads nodes then rels into a fresh engine through ld.
// reachComplete=false degrades not-reached nodes to ReachUnknown (see
// buildNodeRows). verifyExpired may be nil (see expiredEphemeralVerifier).
// boosted overrides only asset-risk columns; nil loads base scores for
// reference tests. Source assets remain unchanged.
func loadGraph(ctx context.Context, ld GraphLoader, assets []asset.Asset, edges []asset.Edge, ov reachOverlay, sigByResource map[string]NodeSignals, reachComplete bool, verifyExpired expiredEphemeralVerifier, boosted map[string]uint8) (copyStats, error) {
	logger := log.FromContext(ctx)

	// ── Nodes ────────────────────────────────────────────────────────────────
	//
	// Rows stream straight from the asset slice into the loader. Nothing
	// materialises a second copy of the node set: the source assets slice is
	// still needed afterwards by the score stash, cache prewarm and WriteSnapshot,
	// so holding a second full-size copy alongside it is memory the rebuild
	// cannot afford at scale.
	//
	// nodeLabel is the single id→label index of everything loaded. It is the dedup
	// set during the walk, the endpoint pre-filter for rel rows (a rel to an absent
	// endpoint must be dropped exactly as the UNWIND MATCH skipped it), and the
	// evidence relLoadSet uses to tell "endpoint is not in the graph" (expected)
	// from "endpoint is in the graph under a different label than the rel
	// declares" (always a bug).
	nodeLabel := make(map[string]string, len(assets))
	nodes := 0
	err := streamNodeRows(assets, ov, sigByResource, reachComplete, boosted, nodeLabel, func(label, id string, vals []any) error {
		if err := ld.NodeRow(label, id, vals); err != nil {
			return err
		}
		nodes++
		return nil
	})
	if err != nil {
		return copyStats{}, fmt.Errorf("bulkSyncCopy: write nodes: %w", err)
	}
	if err := ld.CommitNodes(); err != nil {
		return copyStats{}, fmt.Errorf("bulkSyncCopy: %w", err)
	}

	// ── Sentinels (created after the nodes, before the rels) ─────────────────
	// Preserve the old writer's first risk-bearing label for each reserved ID.
	// A Package occurrence is skipped by that writer even if it won the dedup.
	internetScore, secretScore := sentinelRiskScores(assets, boosted)
	if err := ld.SeedSentinels(internetScore, secretScore); err != nil {
		logger.Warn().Err(err).Msg("graphstore: sentinel seed")
	}
	// Sentinels are :Asset/:DataClass unconditionally — they are MERGE'd under those
	// labels above, so the index must agree even in the degenerate case where an
	// asset claimed a sentinel ID.
	nodeLabel[InternetNodeID] = NodeAsset
	nodeLabel[secretWildcardID] = NodeAsset
	for _, dc := range dataClassSentinelIDs {
		nodeLabel[dc] = NodeDataClass
	}

	// ── Rels ─────────────────────────────────────────────────────────────────
	byType := map[string]edgeTypeLoad{}
	for i := range edges {
		l := byType[edges[i].EdgeType]
		l.fetched++
		byType[edges[i].EdgeType] = l
	}

	// Verify "expired" against the asset table BEFORE classifying a single row,
	// rather than trusting each edge's own declared src_type/dst_type. One bulk
	// query over missing endpoint IDs — never one per edge. Cloud deletions also
	// have authoritative lifecycle records after inventory retirement.
	// verifyExpired == nil (LoadFromSnapshot's fast-boot path, which deliberately
	// avoids a ClickHouse round trip) degrades to an empty verified set: every such
	// row reports relRowEndpointAbsent instead of relRowEndpointExpired for that
	// one build, corrected by the background refresh that follows it.
	//
	// Only an edge routed to a loaded rel table is ever classified (rels.add
	// returns before classifyRelEndpoints otherwise), so only its endpoints are
	// asked about. The unrouted rows (runs_package to packages and the like) can
	// outnumber the loadable ones many times over, and every 500 extra ids is
	// another sequential deletion-proof round trip inside this phase.
	verifiedExpired := map[string]bool{}
	if verifyExpired != nil {
		candidates := make(map[string]struct{}, 64)
		for i := range edges {
			e := &edges[i]
			if relTableForEdge(*e) == "" {
				continue
			}
			if _, loaded := nodeLabel[e.SrcID]; !loaded {
				candidates[e.SrcID] = struct{}{}
			}
			if _, loaded := nodeLabel[e.DstID]; !loaded {
				candidates[e.DstID] = struct{}{}
			}
		}
		if len(candidates) > 0 {
			ids := make([]string, 0, len(candidates))
			for id := range candidates {
				ids = append(ids, id)
			}
			verifiedExpired, err = verifyExpired(ctx, ids)
			if err != nil {
				return copyStats{}, fmt.Errorf("bulkSyncCopy: verify expired ephemeral endpoints: %w", err)
			}
		}
	}

	// Stream the edges into the loader in ONE pass, rather than materialising a
	// map[string]any per loadable edge first (buildEdgeRows) and holding them all
	// alongside the asset slice, the edge slice and nodeLabel — that transient,
	// not the graph engine itself, would be the dominant memory cost of a rebuild.
	// Equivalence with the map-based form rests on TestEdgeRowKeysMatchRelSpec.
	rels := newRelLoadSet()
	for i := range edges {
		if err := rels.add(&edges[i], nodeLabel, verifiedExpired, ld.RelRow); err != nil {
			return copyStats{}, fmt.Errorf("bulkSyncCopy: write rel rows: %w", err)
		}
	}
	tableRows, err := ld.Finish()
	if err != nil {
		return copyStats{}, fmt.Errorf("bulkSyncCopy: %w", err)
	}

	edgeCount := 0
	dropMismatch, dropAbsent, dropExpired := 0, 0, 0
	reachMismatched := map[string]int{}
	for relTable, rs := range rels.stats {
		dropMismatch += rs.labelMismatch
		dropAbsent += rs.endpointAbsent
		dropExpired += rs.endpointExpired
		for et, l := range rs.byType {
			agg := byType[et]
			agg.loaded += l.loaded
			agg.labelMismatch += l.labelMismatch
			agg.endpointAbsent += l.endpointAbsent
			agg.endpointExpired += l.endpointExpired
			byType[et] = agg
		}
		// Per-rel accounting, not just the total: a Reach rel losing rows to a
		// label mismatch degrades the reach signal AND is always a bug, while the
		// same rel losing rows to a dangling endpoint is normal attrition.
		if rs.labelMismatch > 0 && reachRels[relTable] {
			reachMismatched[relTable] = rs.labelMismatch
		}
		edgeCount += rs.written
	}

	stats := copyStats{
		nodeTableRows:        tableRows,
		edgesLoaded:          edgeCount,
		droppedNotLoaded:     len(edges) - edgeCount - dropMismatch - dropAbsent - dropExpired,
		droppedEndpointMiss:  dropAbsent,
		droppedEndpointGone:  dropExpired,
		droppedLabelMismatch: dropMismatch,
		droppedUnsafeID:      countUnsafeIDs(assets),
		reachRelsMismatched:  reachMismatched,
		byType:               byType,
		// verifiedExpiry records whether THIS build's expired/absent split rests
		// on a real ClickHouse verification, or degrades to "everything reads
		// absent" because verifyExpired was nil (LoadFromSnapshot's fast-boot
		// path). expiredShareStepChanges must never compare a verified build
		// against an unverified one: the unverified side's expired share is
		// artificially 0 by construction, not because expiry actually dropped.
		verifiedExpiry: verifyExpired != nil,
	}
	logEvent := logger.Info().Int("nodes", nodes).Int("edges", edgeCount).
		Int("dropped_not_loaded", stats.droppedNotLoaded).
		Int("dropped_endpoint_missing", stats.droppedEndpointMiss).
		Int("dropped_endpoint_expired", stats.droppedEndpointGone).
		Int("dropped_label_mismatch", stats.droppedLabelMismatch)
	if stats.droppedUnsafeID > 0 {
		logger.Warn().Int("dropped_unsafe_id", stats.droppedUnsafeID).
			Msg("graphstore: assets whose id contains a pipe or line break were not loaded into the graph engine (the COPY format cannot carry them); their edges drop as endpoint-missing")
	}
	if over := stats.danglingOverBudget(); len(over) > 0 {
		// Warn, not Info: an edge type losing more of its rows to unknown ids than
		// the registry says to expect is either a producer emitting ids nothing
		// collects, or a load-set exclusion that should not be there.
		logger.Warn().Interface("edge_types_over_dangling_budget", over).
			Msg("graphstore: edge rows dropped because their endpoint is not in the inventory at all, above the budget declared in internal/graphschema — a producer is emitting ids nothing collects, or an endpoint type is being excluded from the graph that should not be")
	}
	if stats.droppedSecurityEdges() {
		// Warn, not Info: this is the signature of the label-mismatch bug class, and
		// it means blast radius and every Cypher traversal over these rels is
		// understated for this build.
		logger.Warn().Interface("reach_rels_label_mismatched", reachMismatched).
			Msg("graphstore: security-critical edges dropped at load because their endpoint carries a different node label than the rel declares — blast radius and attack-path queries are understated; fix the producer/rel label agreement")
	}
	logEvent.Msg("graphstore: bulk sync complete (COPY)")
	// These COPY calls complete synchronously. Observe cancellation on return
	// so both source and snapshot callers discard the replacement before publication.
	if err := ctx.Err(); err != nil {
		return copyStats{}, fmt.Errorf("bulkSyncCopy: canceled before publication: %w", err)
	}
	return stats, nil
}

// relLoadStats is the outcome of writing one rel table's CSV, split by WHY each
// unwritten row was dropped and broken down per edge_type.
type relLoadStats struct {
	written         int
	labelMismatch   int
	endpointAbsent  int
	endpointExpired int
	byType          map[string]edgeTypeLoad
}

// csvSafeID reports whether id survives the COPY files unchanged. An id that
// does not is never loaded (streamNodeRows skips it, so rel rows to it drop as
// endpoint-absent): sanitizing it like a property value would load a
// different id — one by-id lookups miss and that can collide with a real
// node's primary key — while writing it raw makes COPY abort the whole rebuild.
func csvSafeID(id string) bool { return !strings.ContainsAny(id, "|\r\n") }

// countUnsafeIDs counts the assets streamNodeRows will skip for csvSafeID.
func countUnsafeIDs(assets []asset.Asset) int {
	n := 0
	for i := range assets {
		if !csvSafeID(assets[i].ID) {
			n++
		}
	}
	return n
}
