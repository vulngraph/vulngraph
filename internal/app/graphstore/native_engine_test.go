package graphstore

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/explore"
)

// The loader, writer and lanes of the native engine, each against the
// The graph engine behaviour it replicates.

// engineCount runs a trusted count query on eng.
func engineCount(t *testing.T, eng GraphEngine, q string) int64 {
	t.Helper()
	var n int64
	require.NoError(t, eng.Read(context.Background(), time.Second, func(gq GraphQuerier) error {
		res, err := gq.Query(q, nil)
		if err != nil {
			return err
		}
		defer res.Close()
		n, err = scanCount(res)
		return err
	}))
	return n
}

// A DataClass asset that claims a sentinel id fails the whole sentinel seed:
// none of the six DataClass sentinels is created, the warning names the
// duplicate, and the internet and secret sentinels are still merged.
func TestNativeSentinelSeed(t *testing.T) {
	assets := []asset.Asset{
		{ID: "dataclass:health", Name: "h", Type: "data_class", Provider: "aws"},
		{ID: "internet", Name: "net", Type: "k8s_pod", Provider: "gcp", RiskScore: 9},
		{ID: "secret:*", Name: "sec", Type: "s3_bucket", Provider: "aws", Region: "r", AccountID: "a", RiskScore: 7},
	}
	queries := []string{
		"MATCH (n:DataClass) RETURN n.id, n.classification, id(n)",
		"MATCH (n) WHERE n.id IN ['internet', 'secret:*'] RETURN label(n), n, id(n)",
	}
	eng := openRegressionEngine(t, assets, nil, nil)
	g := newGolden(t, "engine/sentinel_seed")
	for _, q := range queries {
		g.put(q, answer(q, runParityQuery(eng, q, nil, false)))
	}
	g.check()
	assert.EqualValues(t, 1, engineCount(t, eng, "MATCH (n:DataClass) RETURN count(n) AS c"))

	native, err := openNative(64, 0)
	require.NoError(t, err)
	ld, err := native.Load()
	require.NoError(t, err)
	defer ld.Close()
	require.NoError(t, ld.NodeRow(NodeDataClass, "dataclass:pii", []any{"dataclass:pii", nil}))
	require.NoError(t, ld.CommitNodes())
	require.EqualError(t, ld.SeedSentinels(1, 2), "dataclass sentinels: unwindInsert execute batch 0: Runtime exception: "+
		"Found duplicated primary key value dataclass:pii, which violates the uniqueness constraint of the primary key column.")
}

// SetNodeColumns stores parameter values as given (an empty string stays
// empty), skips rows with no node, and leaves other labels alone.
func TestNativeWriter(t *testing.T) {
	assets, edges, sigs := parityFixture()
	engs := []GraphEngine{openRegressionEngine(t, assets, edges, sigs)}
	rows := []map[string]any{
		{"id": "role-1", "score": int32(5), "has_kev": int32(1)},
		{"id": "nope", "score": int32(6), "has_kev": int32(0)},
	}
	pkgRows := []map[string]any{{"id": "pkg-1", "cve_id": "", "epss_score": 0.25}}
	for _, eng := range engs {
		w, err := eng.Writer()
		require.NoError(t, err)
		require.NoError(t, w.SetNodeColumns(NodeIamRole, []string{"score", "has_kev"}, rows))
		require.NoError(t, w.SetNodeColumns(NodePackage, []string{"cve_id", "epss_score"}, pkgRows))
		w.Close()
	}
	g := newGolden(t, "engine/writer")
	for _, q := range []string{"MATCH (n:IamRole) RETURN n", "MATCH (n:Package) RETURN n.cve_id, n.epss_score", "MATCH (n:Asset) RETURN n.score"} {
		g.put(q, answer(q, runParityQuery(engs[0], q, nil, false)))
	}
	g.check()
}

// The comment-lexing write bypasses are refused through the Service, and
// the graph is unchanged: the native grammar has no write clause at all.
func TestNativeRunCypherRefusesWriteBypasses(t *testing.T) {
	svc, err := Open(64, 1, "")
	require.NoError(t, err)
	defer svc.Close()
	assets, edges, sigs := digestFixture()
	require.NoError(t, svc.SyncFromSources(context.Background(), 0, stubAssets{assets}, stubEdges{edges}, stubSignals{sigs}))
	before, _, _, err := svc.NodeCounts(context.Background())
	require.NoError(t, err)
	for _, q := range []string{
		`MATCH (n:Asset) /* **/ ' */ DETACH DELETE n //'`,
		`RETURN 1 /* **/ ' */; CREATE (:Asset {id:'evil'}) //'`,
		`MATCH (n) DETACH DELETE n`,
		`CREATE (:Asset {id: 'evil'})`,
	} {
		_, err := svc.RunCypherBudget(context.Background(), q, QueryBudget{})
		require.ErrorIs(t, err, ErrReadOnly, q)
		require.ErrorIs(t, err, explore.ErrInvalidQuery, q)
	}
	after, _, _, err := svc.NodeCounts(context.Background())
	require.NoError(t, err)
	assert.Equal(t, before, after)
}

// The lanes keep the graph engine's slot counts: TryRead refuses at once when every
// internal slot is held, the cypher lane has its own two slots, and the
// counters say so.
func TestNativeReadLanes(t *testing.T) {
	eng, err := openNative(64, 1)
	require.NoError(t, err)
	held := make(chan struct{})
	release, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		_ = eng.Read(context.Background(), time.Minute, func(GraphQuerier) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	require.ErrorIs(t, eng.TryRead(context.Background(), time.Second, func(GraphQuerier) error { return nil }), ErrPoolBusy)
	require.NoError(t, eng.ReadCypher(context.Background(), time.Second, func(GraphQuerier) error { return nil }),
		"the cypher lane is separate from the internal one")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, eng.Read(ctx, time.Second, func(GraphQuerier) error { return nil }), context.Canceled)
	close(release)
	<-finished
	require.NoError(t, eng.TryRead(context.Background(), time.Second, func(GraphQuerier) error { return nil }))
	st := eng.Stats()
	assert.EqualValues(t, 2, st.PoolBusyHits, "one TryRead refusal and one cancelled wait")
	assert.EqualValues(t, 3, st.Queries, "the held read, the cypher read and the last TryRead")
	assert.Equal(t, cypherPoolSize, cap(eng.cypherSlots))
}

// An expired deadline on the cypher lane is a timeout, as on the graph engine.
func TestNativeTimeoutIsATimeout(t *testing.T) {
	assets, edges, sigs := syntheticGraph(1, 40, 60)
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	loadEngine(t, eng, assets, edges, sigs)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	q := &nativeQuerier{e: eng, snap: eng.store.Current(), ctx: ctx, timeout: time.Second, depth: cypherMaxPathDepth}
	_, err = q.QueryUntrusted("MATCH (a)-[*1..6]-(b) RETURN count(*)", cypherResultBudget)
	require.ErrorIs(t, err, explore.ErrQueryTimeout)
}

// Each query in one Read gets the whole timeout, as each graph engine query
// does: time spent before it does not count against it.
func TestNativeTimeoutIsPerQuery(t *testing.T) {
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	loadEngine(t, eng, nil, nil, nil)
	err = eng.Read(context.Background(), 100*time.Millisecond, func(q GraphQuerier) error {
		time.Sleep(150 * time.Millisecond)
		res, err := q.Query("RETURN 1", nil)
		if err != nil {
			return err
		}
		res.Close()
		return nil
	})
	require.NoError(t, err)
}

// A query stops at its timeout wherever it is spending the time, including
// inside one expression's per-element loop.
func TestNativeTimeoutStopsExpressionLoops(t *testing.T) {
	eng, err := openNative(256, 0)
	require.NoError(t, err)
	loadEngine(t, eng, nil, nil, nil)
	for _, q := range []string{
		"RETURN all(x IN range(1, 100000) WHERE size(range(1, 1000)) > 0)",
		"UNWIND range(1, 100000) AS x RETURN count(DISTINCT size(range(1, 1000)))",
	} {
		start := time.Now()
		err := eng.ReadCypher(context.Background(), 200*time.Millisecond, func(gq GraphQuerier) error {
			_, err := gq.QueryUntrusted(q, cypherResultBudget)
			return err
		})
		require.ErrorIs(t, err, explore.ErrQueryTimeout, q)
		assert.Less(t, time.Since(start), 2*time.Second*raceSlowdown, q)
	}
}

// Working memory is bounded across the engine: a sort that outgrows the
// pool fails as the graph engine's full buffer pool does and gives its memory back;
// ORDER BY … LIMIT keeps only the rows it can return.
func TestNativeMemoryPoolBoundsWorkingMemory(t *testing.T) {
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	loadEngine(t, eng, nil, nil, nil)
	run := func(q string) (int, error) {
		n := 0
		err := eng.ReadCypher(context.Background(), 20*time.Second, func(gq GraphQuerier) error {
			res, err := gq.QueryUntrusted(q, cypherResultBudget)
			if err != nil {
				return err
			}
			defer res.Close()
			for res.HasNext() {
				if _, err := res.Next(); err != nil {
					return err
				}
				n++
			}
			return nil
		})
		return n, err
	}
	_, err = run("UNWIND range(1, 1000000) AS x RETURN x ORDER BY x DESC")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "The buffer pool is full")
	assert.Zero(t, eng.cypherPool.Used(), "a failed run returns what it held")
	n, err := run("UNWIND range(1, 1000000) AS x RETURN x ORDER BY x DESC SKIP 2 LIMIT 5")
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	_, err = run("UNWIND range(1, 2000000) AS x UNWIND [1, 2, 3] AS y RETURN collect(x)")
	assert.ErrorContains(t, err, "The buffer pool is full")
	_, err = run("UNWIND range(1, 1000000) AS x RETURN DISTINCT x")
	assert.ErrorContains(t, err, "The buffer pool is full")
	assert.Zero(t, eng.cypherPool.Used())
}

// Plans are cached by parameter types as the binder sees them: a list by
// its first non-NULL element.
func TestNativePlanKeyTypesListsByFirstNonNull(t *testing.T) {
	q := "RETURN $l"
	strs := planKey(q, 6, map[string]any{"l": []any{nil, "a"}})
	ints := planKey(q, 6, map[string]any{"l": []any{nil, int64(1)}})
	assert.NotEqual(t, strs, ints)
	assert.Equal(t, strs, planKey(q, 6, map[string]any{"l": []any{"b"}}))
}

// A refreshed row whose id is not a string is an error, not a skipped row:
// a skip would leave the node's columns stale and read as refreshed.
func TestNativeSetNodeColumnsRefusesNonStringID(t *testing.T) {
	eng, err := openNative(64, 0)
	require.NoError(t, err)
	loadEngine(t, eng, nil, nil, nil)
	w, err := eng.Writer()
	require.NoError(t, err)
	defer w.Close()
	err = w.SetNodeColumns(NodeAsset, []string{"score"}, []map[string]any{{"id": 7, "score": int32(1)}})
	require.ErrorContains(t, err, "not a string")
}

// Chains of variable-length hops stay fast on the native engine: a
// selective filter far down the chain anchors it, a walk nothing reads,
// under a projection that does not count rows, expands as a set of
// endpoints, and the partial matches before it collapse to their distinct
// live states (graphnative/dedupe.go). The slowest query, the DataClass
// chain, took 2-5 s on a shared runner while its 1,270 prefix rows were
// each joined with every endpoint; deduplicated it takes about 0.5 s on a
// 2-CPU container. Enumerating the walks does not finish inside the
// deadline at all.
func TestNativeVarLengthChainsStayFast(t *testing.T) {
	if testing.Short() {
		t.Skip("loads the large synthetic graph")
	}
	assets, edges, sigs := syntheticGraph(11, 300, 500)
	eng, err := openNative(1024, 0)
	require.NoError(t, err)
	loadEngine(t, eng, assets, edges, sigs)
	for _, q := range []string{
		"MATCH (a1:Repo)-[*2..4]->(n2)-[:MemberOfGroup]->(n3)-[]->(n4) WHERE n4.id ENDS WITH 'subn' RETURN n3.provider, n4",
		"MATCH (a1:DataClass|Asset)<-[:ContainsData]-(n2:Asset)<-[]-(n3)-[r4*2..4]->(n5) WHERE n3.id STARTS WITH 'ec2_' WITH upper(n5.id) AS k, min(a1.classification) AS v RETURN count(*)",
		"MATCH (g:`Group`)-[*2..4]->()-[r:ConnectedViaSG]->(:Asset)-[*1..3]-() RETURN collect(DISTINCT r.via)",
		"MATCH (g:`Group`)-[*2..4]->(m)-[:ConnectedViaSG]->(:Asset)-[*1..3]-() RETURN DISTINCT m.id",
		"MATCH (a:Asset) WHERE EXISTS { MATCH (a)-[*1..6]-(b:IamRole) } RETURN count(*)",
	} {
		start := time.Now()
		err := eng.ReadCypher(context.Background(), 10*time.Second*raceSlowdown, func(gq GraphQuerier) error {
			res, err := gq.QueryUntrusted(q, cypherResultBudget)
			if err != nil {
				return err
			}
			res.Close()
			return nil
		})
		require.NoError(t, err, q)
		assert.Less(t, time.Since(start), 2*time.Second*raceSlowdown, q)
	}
}
