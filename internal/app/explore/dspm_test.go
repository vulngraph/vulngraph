package explore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// dspmFake answers each of the three DSPM aggregates with canned rows, keyed by a
// distinctive fragment of the query. This is the whole reason the tile maths moved
// out of the browser: the numbers are now assertable.
type dspmFake struct {
	attr    []map[string]any
	classes []map[string]any
	conf    []map[string]any
	total   []map[string]any
	err     error
	queries []string
}

func (f *dspmFake) RunCypher(_ context.Context, q string, _, _ int) (Result, error) {
	f.queries = append(f.queries, q)
	if f.err != nil {
		return Result{}, f.err
	}
	switch {
	case strings.Contains(q, "AS strongest"):
		return Result{Rows: f.conf}, nil
	case strings.Contains(q, "r.confidence"):
		return Result{Rows: f.classes}, nil
	case strings.Contains(q, "a.public_tier AS public_tier"):
		return Result{Rows: f.attr}, nil
	default:
		return Result{Rows: f.total}, nil
	}
}

// row builds one aggregate row with float64 counts — the shape a JSON round-trip
// produces, which rowInt must handle (an int-only reader would zero every tile).
func row(kv map[string]any) map[string]any { return kv }

// sampleShape is a synthetic population with the shape a large graph produces
// (vault entries far outnumbering data stores), with the graded data signals applied. It is the fixture for the tile assertions below.
func sampleShape() *dspmFake {
	return &dspmFake{
		attr: []map[string]any{
			// Credential vault entries: counted, but never in an exposure or
			// encryption tile.
			row(map[string]any{"type": "secretsmanager_secret", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(2), "n": float64(4000)}),
			row(map[string]any{"type": "ssm_parameter", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(2), "n": float64(500)}),
			row(map[string]any{"type": "gcp_secret", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(2), "n": float64(300)}),
			// Real data stores.
			row(map[string]any{"type": "s3_bucket", "public_tier": float64(2), "exposed": float64(1), "encrypted": float64(0), "n": float64(1)}),
			row(map[string]any{"type": "s3_bucket", "public_tier": float64(1), "exposed": float64(0), "encrypted": float64(1), "n": float64(20)}),
			row(map[string]any{"type": "s3_bucket", "public_tier": float64(3), "exposed": float64(0), "encrypted": float64(2), "n": float64(20)}),
			row(map[string]any{"type": "rds_instance", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(0), "n": float64(4)}),
			row(map[string]any{"type": "gcs_bucket", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(2), "n": float64(45)}),
			row(map[string]any{"type": "cloudsql_instance", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(2), "n": float64(10)}),
		},
		total: []map[string]any{
			row(map[string]any{"type": "s3_bucket", "n": float64(4000)}),
			row(map[string]any{"type": "secretsmanager_secret", "n": float64(4000)}),
			row(map[string]any{"type": "ssm_parameter", "n": float64(500)}),
			row(map[string]any{"type": "gcp_secret", "n": float64(300)}),
			row(map[string]any{"type": "gcs_bucket", "n": float64(300)}),
			row(map[string]any{"type": "rds_instance", "n": float64(50)}),
			row(map[string]any{"type": "cloudsql_instance", "n": float64(50)}),
		},
		classes: []map[string]any{
			row(map[string]any{"class": "dataclass:credentials", "confidence": "high", "type": "secretsmanager_secret", "n": float64(4000)}),
			row(map[string]any{"class": "dataclass:credentials", "confidence": "high", "type": "ssm_parameter", "n": float64(500)}),
			row(map[string]any{"class": "dataclass:credentials", "confidence": "high", "type": "gcp_secret", "n": float64(300)}),
			row(map[string]any{"class": "dataclass:financial", "confidence": "medium", "type": "s3_bucket", "n": float64(30)}),
			row(map[string]any{"class": "dataclass:pii", "confidence": "medium", "type": "s3_bucket", "n": float64(10)}),
			row(map[string]any{"class": "dataclass:pii", "confidence": "high", "type": "gcs_bucket", "n": float64(5)}),
			row(map[string]any{"class": "dataclass:internal", "confidence": "low", "type": "s3_bucket", "n": float64(3500)}),
		},
		conf: []map[string]any{
			row(map[string]any{"type": "secretsmanager_secret", "strongest": float64(2), "n": float64(4000)}),
			row(map[string]any{"type": "s3_bucket", "strongest": float64(1), "n": float64(40)}),
			row(map[string]any{"type": "gcs_bucket", "strongest": float64(2), "n": float64(5)}),
		},
	}
}

func TestDSPMSummary_StorePopulationSplitsVaultFromDataStores(t *testing.T) {
	got, err := DSPMSummaryFrom(context.Background(), sampleShape())
	require.NoError(t, err)

	// The headline number. Thousands of credential-vault entries no longer masquerade as
	// classified data stores — they are counted, separately, as what they are.
	require.Equal(t, 4800, got.Stores.SecretVault)
	require.Equal(t, 1+20+20+4+45+10, got.Stores.Sensitive)
	require.Equal(t, 4000+4000+500+300+300+50+50, got.Stores.Total)
	require.Greater(t, got.Stores.Internal, 0)
	require.Equal(t, got.Stores.Total-got.Stores.Sensitive-got.Stores.SecretVault, got.Stores.Internal)
}

// TestDSPMSummary_ExposedAndPublicAreDifferentFacts is the regression guard for
// the duplicated tile: "exposed sensitive" and "public sensitive" showed the
// same fact, because exposed was defined as (exposed OR public) — a superset.
func TestDSPMSummary_ExposedAndPublicAreDifferentFacts(t *testing.T) {
	got, err := DSPMSummaryFrom(context.Background(), sampleShape())
	require.NoError(t, err)

	require.Equal(t, 1, got.Exposure.PublicConfirmed, "only observed unauthenticated access is confirmed")
	require.Equal(t, 20, got.Exposure.PublicPossible, "possible is its own number, not folded into public")
	require.Equal(t, 20, got.Exposure.PublicUnobserved, "unreadable exposure config is a coverage gap, not an exposure")
	require.Equal(t, 1, got.Exposure.NetworkExposed, "a graph exposure PATH — a different measurement from config-public")

	// The two tiles must not be able to show the same number by construction.
	require.NotEqual(t, got.Exposure.PublicConfirmed+got.Exposure.PublicPossible, got.Exposure.PublicOrExposed+1)
	require.Equal(t, 21, got.Exposure.PublicOrExposed, "the union is available but is not a tile")
}

// TestDSPMSummary_EncryptionIsThreeStateWithStatedCoverage guards the other
// direction of the encryption fix: unknowns must not become unencrypted either.
func TestDSPMSummary_EncryptionIsThreeStateWithStatedCoverage(t *testing.T) {
	got, err := DSPMSummaryFrom(context.Background(), sampleShape())
	require.NoError(t, err)

	require.Equal(t, 5, got.Encryption.Unencrypted, "observed negatives only")
	require.Equal(t, 20, got.Encryption.Encrypted)
	require.Equal(t, 75, got.Encryption.Unknown, "never observed — neither an alarm nor a pass")
	require.Equal(t, []string{"rds_instance", "s3_bucket"}, got.Encryption.ObservedTypes,
		"the tile is a measurement over these types and must say so")
	require.Equal(t, 25, got.Encryption.CoveragePct, "25 observed of 100 sensitive stores")
	require.Equal(t, got.Stores.Sensitive,
		got.Encryption.Unencrypted+got.Encryption.Encrypted+got.Encryption.Unknown,
		"every sensitive store lands in exactly one encryption state")
}

func TestDSPMSummary_ConfidenceSeparatesTagsFromGuesses(t *testing.T) {
	got, err := DSPMSummaryFrom(context.Background(), sampleShape())
	require.NoError(t, err)

	// Page-level split covers sensitive DATA stores only (vault entries excluded,
	// same scope as Stores.Sensitive).
	require.Equal(t, 5, got.Confidence.Asserted, "operator-tagged")
	require.Equal(t, 40, got.Confidence.Inferred, "name-pattern guesses")
	require.Equal(t, 0, got.Confidence.Unknown)

	byClass := map[string]DSPMClassCount{}
	for _, c := range got.Classes {
		byClass[c.Class] = c
	}
	require.Equal(t, 4800, byClass["credentials"].Stores)
	require.Equal(t, 4800, byClass["credentials"].Asserted)
	require.Equal(t, 15, byClass["pii"].Stores)
	require.Equal(t, 5, byClass["pii"].Asserted)
	require.Equal(t, 10, byClass["pii"].Inferred)
	require.True(t, byClass["pii"].Sensitive)
	require.False(t, byClass["internal"].Sensitive)
	// Sorted by population, descending.
	require.Equal(t, "credentials", got.Classes[0].Class)
}

// TestDSPMSummary_PreV53ConfidenceIsReportedNotGuessed: a snapshot written before
// the confidence column existed has an empty confidence, and that must surface as
// unknown rather than being counted as either asserted or inferred.
func TestDSPMSummary_PreV53ConfidenceIsReportedNotGuessed(t *testing.T) {
	f := sampleShape()
	f.classes = []map[string]any{
		row(map[string]any{"class": "dataclass:pii", "confidence": "", "type": "s3_bucket", "n": float64(9)}),
	}
	f.conf = []map[string]any{
		row(map[string]any{"type": "s3_bucket", "strongest": float64(0), "n": float64(9)}),
	}
	got, err := DSPMSummaryFrom(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, 9, got.Confidence.Unknown)
	require.Zero(t, got.Confidence.Asserted)
	require.Zero(t, got.Confidence.Inferred)
}

// A store with two sensitive classes (a name-guessed pii and a tagged
// financial) is one store in the confidence split, at its strongest class:
// the split sums to Stores.Sensitive, where per-class rows would count it
// twice.
func TestDSPMSummary_ConfidenceCountsATwoClassStoreOnce(t *testing.T) {
	f := &dspmFake{
		attr: []map[string]any{
			row(map[string]any{"type": "s3_bucket", "public_tier": float64(0), "exposed": float64(0), "encrypted": float64(1), "n": float64(1)}),
		},
		total: []map[string]any{row(map[string]any{"type": "s3_bucket", "n": float64(1)})},
		classes: []map[string]any{
			row(map[string]any{"class": "dataclass:pii", "confidence": "medium", "type": "s3_bucket", "n": float64(1)}),
			row(map[string]any{"class": "dataclass:financial", "confidence": "high", "type": "s3_bucket", "n": float64(1)}),
		},
		conf: []map[string]any{row(map[string]any{"type": "s3_bucket", "strongest": float64(2), "n": float64(1)})},
	}
	got, err := DSPMSummaryFrom(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, DSPMConfidenceCounts{Asserted: 1}, got.Confidence)
	require.Equal(t, got.Stores.Sensitive, got.Confidence.Asserted+got.Confidence.Inferred+got.Confidence.Unknown)
	require.Contains(t, dspmConfidenceQuery, "WITH a, max(CASE r.confidence WHEN 'high' THEN 2 WHEN 'medium' THEN 1 ELSE 0 END)",
		"each store is grouped once, at its strongest class")
	require.Contains(t, dspmConfidenceQuery, dspmSensitiveWhere, "the internal floor class is not a sensitive class")
}

func TestDSPMSummary_CarriesTheHeuristicCaveat(t *testing.T) {
	got, err := DSPMSummaryFrom(context.Background(), sampleShape())
	require.NoError(t, err)
	require.Contains(t, got.Caveat, "not a scan result")
	require.Contains(t, got.Method, "no file contents are read")
}

// TestDSPMSummary_RefusesTruncatedAggregates: the engine truncates scalar ROWS at
// the node budget, so a small budget would silently drop aggregate groups. A
// partial aggregate is a wrong security number, not a stale one.
func TestDSPMSummary_RefusesTruncatedAggregates(t *testing.T) {
	f := &truncatingFake{}
	_, err := DSPMSummaryFrom(context.Background(), f)
	require.ErrorContains(t, err, "would undercount")
}

func TestDSPMSummary_BudgetHasHeadroom(t *testing.T) {
	f := sampleShape()
	_, err := DSPMSummaryFrom(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, 2000, dspmAggregateBudget,
		"a budget near the real cardinality (types x tiers x exposure x encryption) would truncate a tile")
}

func TestDSPMSummary_QueriesUseDistinctAssetCounts(t *testing.T) {
	f := sampleShape()
	_, err := DSPMSummaryFrom(context.Background(), f)
	require.NoError(t, err)
	require.Len(t, f.queries, 4)
	for _, q := range f.queries {
		require.Contains(t, q, "count(DISTINCT a)",
			"a store with two data classes must not be counted twice")
	}
}

type truncatingFake struct{}

func (truncatingFake) RunCypher(context.Context, string, int, int) (Result, error) {
	return Result{Rows: []map[string]any{{"n": float64(1)}}, Truncated: true}, nil
}

func TestDSPMSummaryHandler(t *testing.T) {
	h := NewHandler(nil, sampleShape())
	rec := httptest.NewRecorder()
	h.DSPMSummary(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/summary", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var out DSPMSummary
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
	require.Equal(t, 4800, out.Stores.SecretVault)
}

func TestDSPMSummaryHandler_NoEngine(t *testing.T) {
	h := NewHandler(nil, nil)
	rec := httptest.NewRecorder()
	h.DSPMSummary(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/summary", nil))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestDSPMSummaryHandler_QueryError(t *testing.T) {
	h := NewHandler(nil, &dspmFake{err: errors.New("graph engine down")})
	rec := httptest.NewRecorder()
	h.DSPMSummary(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/summary", nil))
	require.Equal(t, http.StatusInternalServerError, rec.Code)
}

// TestDSPMStoresQuery_RanksConfirmedAboveUnobserved is the ordering fix. A raw
// `ORDER BY a.public_tier DESC` puts tier 3 (unobserved — the least urgent) on
// top, and the old client-side scorer had the inverse bug: it gave a *possible*
// bucket a higher risk bonus than a *confirmed* one, under a comment claiming the
// opposite.
func TestDSPMStoresQuery_RanksConfirmedAboveUnobserved(t *testing.T) {
	q, err := dspmStoresQuery(LensSensitive, 500)
	require.NoError(t, err)
	require.NotContains(t, q, "ORDER BY a.public_tier DESC",
		"a raw DESC on the tier column ranks unobserved above confirmed")
	require.Contains(t, q, "CASE a.public_tier WHEN 2 THEN 3 WHEN 1 THEN 2 WHEN 3 THEN 1 ELSE 0 END DESC")
}

func TestDSPMStoresQuery_LensPredicates(t *testing.T) {
	for lens, want := range map[DSPMLens]string{
		LensPublicConfirmed:   "a.public_tier = 2",
		LensPublicPossible:    "a.public_tier = 1",
		LensPublicUnobserved:  "a.public_tier = 3",
		LensNetworkExposed:    "a.exposed = 1",
		LensUnencrypted:       "a.encrypted = 0",
		LensEncryptionUnknown: "a.encrypted = 2",
	} {
		q, err := dspmStoresQuery(lens, 10)
		require.NoError(t, err, lens)
		require.Contains(t, q, want, lens)
		require.Contains(t, q, "dc.id <> 'dataclass:internal'", lens)
		require.Contains(t, q, "NOT (a.type IN [", string(lens)+" must exclude credential vaults")
	}

	// The vault lens is the only one that INCLUDES them.
	q, err := dspmStoresQuery(LensSecretVault, 10)
	require.NoError(t, err)
	require.NotContains(t, q, "NOT (a.type IN [")
	require.Contains(t, q, "(a.type IN [")

	// "all" has no WHERE at all — the raw classified inventory.
	all, err := dspmStoresQuery(LensAll, 10)
	require.NoError(t, err)
	require.NotContains(t, all, "WHERE")

	_, err = dspmStoresQuery(DSPMLens("nope"), 10)
	require.Error(t, err)
}

func TestDSPMStoresHandler_BadLens400(t *testing.T) {
	h := NewHandler(nil, sampleShape())
	rec := httptest.NewRecorder()
	h.DSPMStores(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/stores?lens=bogus", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestDSPMStoresHandler_DefaultsToSensitive(t *testing.T) {
	f := sampleShape()
	h := NewHandler(nil, f)
	rec := httptest.NewRecorder()
	h.DSPMStores(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/stores", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, f.queries[0], "dc.id <> 'dataclass:internal'")
}

// TestDSPMStoresQuery_LimitsStoresNotRows pins the page to stores: the LIMIT
// sits on the distinct stores, before their class edges are expanded.
func TestDSPMStoresQuery_LimitsStoresNotRows(t *testing.T) {
	q, err := dspmStoresQuery(LensAll, 501)
	require.NoError(t, err)
	limitAt := strings.Index(q, "LIMIT 501")
	require.Greater(t, limitAt, strings.Index(q, "WITH DISTINCT a"), q)
	require.Less(t, limitAt, strings.Index(q, "RETURN a, r, dc"), q)
	require.Equal(t, 1, strings.Count(q, "LIMIT"), q)
}

// storesPage is a worklist read of n stores, each with two classes, sharing
// six DataClass nodes.
type storesPage struct {
	n        int
	maxNodes int
	maxEdges int
}

func (p *storesPage) RunCypher(_ context.Context, _ string, maxNodes, maxEdges int) (Result, error) {
	p.maxNodes, p.maxEdges = maxNodes, maxEdges
	var res Result
	for _, c := range []string{"pii", "financial", "credentials", "health", "pci", "internal"} {
		res.Nodes = append(res.Nodes, Node{ID: "dataclass:" + c, Type: "data_class"})
	}
	for i := 0; i < p.n; i++ {
		if len(res.Nodes) >= maxNodes {
			res.Truncated = true
			break
		}
		id := fmt.Sprintf("store-%04d", i)
		res.Nodes = append(res.Nodes, Node{ID: id, Type: "s3_bucket"})
		res.Edges = append(res.Edges,
			Edge{SrcID: id, DstID: "dataclass:pii", EdgeType: "ContainsData"},
			Edge{SrcID: id, DstID: "dataclass:internal", EdgeType: "ContainsData"})
	}
	return res, nil
}

func dspmStoresPage(t *testing.T, p *storesPage) (stores int, truncated bool) {
	t.Helper()
	h := NewHandler(NewService(nil), p)
	rec := httptest.NewRecorder()
	h.DSPMStores(rec, httptest.NewRequest(http.MethodGet, "/api/dspm/stores?lens=all", nil))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body Result
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	for _, n := range body.Nodes {
		if !strings.HasPrefix(n.ID, "dataclass:") {
			stores++
		}
	}
	for _, e := range body.Edges {
		require.NotEqual(t, fmt.Sprintf("store-%04d", dspmStoreLimit), e.SrcID, "the store past the page keeps no edge")
	}
	return stores, body.Truncated
}

// TestDSPMStoresHandler_PageHoldsWholePage is the "All classified 526" tile
// opening "Data risk (494)": the node budget was the page size, so the six
// DataClass nodes took six stores' places.
func TestDSPMStoresHandler_PageHoldsWholePage(t *testing.T) {
	p := &storesPage{n: 526}
	stores, truncated := dspmStoresPage(t, p)
	require.Equal(t, dspmStoreLimit, stores)
	require.True(t, truncated, "526 stores do not fit a 500-store page")
	require.Greater(t, p.maxEdges, 2*dspmStoreLimit, "every class edge of every store fits the edge budget")

	stores, truncated = dspmStoresPage(t, &storesPage{n: 494})
	require.Equal(t, 494, stores)
	require.False(t, truncated, "a page that holds every store is complete")
}

// A slice of a worklist read keeps its stores in rank order and only the
// classes and edges of those stores, and an offset past the read is empty,
// never the first page again.
func TestSliceDSPMStores(t *testing.T) {
	res := Result{
		Nodes: []Node{{ID: "s1"}, {ID: "dataclass:pii"}, {ID: "s2"}, {ID: "dataclass:secret"}, {ID: "s3"}},
		Edges: []Edge{{SrcID: "s1", DstID: "dataclass:pii"}, {SrcID: "s2", DstID: "dataclass:secret"}, {SrcID: "s3", DstID: "dataclass:pii"}},
	}
	ids := func(ns []Node) []string {
		out := []string{}
		for _, n := range ns {
			out = append(out, n.ID)
		}
		return out
	}
	for _, tc := range []struct {
		name            string
		offset, limit   int
		stores, classes []string
		edges           int
	}{
		{"first", 0, 1, []string{"s1"}, []string{"dataclass:pii"}, 1},
		{"middle", 1, 1, []string{"s2"}, []string{"dataclass:secret"}, 1},
		{"tail shorter than limit", 1, 5, []string{"s2", "s3"}, []string{"dataclass:pii", "dataclass:secret"}, 2},
		{"past the end", 3, 2, []string{}, []string{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := SliceDSPMStores(res, tc.offset, tc.limit)
			require.Equal(t, 3, p.Ranked)
			require.Equal(t, tc.stores, ids(p.Stores))
			require.ElementsMatch(t, tc.classes, ids(p.Classes))
			require.Len(t, p.Edges, tc.edges)
		})
	}
}

func TestRowInt(t *testing.T) {
	require.Equal(t, 5, rowInt(float64(5)))
	require.Equal(t, 5, rowInt(int64(5)))
	require.Equal(t, 5, rowInt(int32(5)))
	require.Equal(t, 5, rowInt(5))
	require.Equal(t, 0, rowInt("5"), "a string count must not be silently coerced")
	require.Equal(t, 0, rowInt(nil))
}
