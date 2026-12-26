package enrich

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// pageEstate is an asset.Service stand-in that serves every read an
// enrichment makes about a resource and counts them by operation.
type pageEstate struct {
	fakeLineage
	rows map[string]asset.Asset

	mu    sync.Mutex
	reads map[string]int
}

func (e *pageEstate) count(op string) {
	e.mu.Lock()
	e.reads[op]++
	e.mu.Unlock()
}

func (e *pageEstate) total() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, c := range e.reads {
		n += c
	}
	return n
}

func (e *pageEstate) Get(_ context.Context, id string) (asset.Asset, error) {
	e.count("get")
	if a, ok := e.rows[id]; ok {
		return a, nil
	}
	return asset.Asset{}, fmt.Errorf("Get: %w", asset.ErrNotFound)
}

func (e *pageEstate) EdgesIntoTypes(ctx context.Context, dstID string, types []string) ([]asset.Edge, error) {
	e.count("edges_into_types")
	var out []asset.Edge
	for _, t := range types {
		in, _ := e.fakeLineage.EdgesInto(ctx, dstID, t)
		out = append(out, in...)
	}
	return out, nil
}

func (e *pageEstate) EdgesOut(ctx context.Context, srcID, edgeType string) ([]asset.Edge, error) {
	e.count("edges_out")
	return e.EdgesOutBatch(ctx, []string{srcID}, edgeType)
}

func (e *pageEstate) HasExposureEdge(ctx context.Context, id string) (bool, error) {
	e.count("has_exposure_edge")
	edges, err := e.EdgesOutBatch(ctx, []string{id}, "exposed_to_internet")
	return len(edges) > 0, err
}

func (e *pageEstate) EdgesInto(ctx context.Context, dstID, edgeType string) ([]asset.Edge, error) {
	e.count("edges_into")
	return e.fakeLineage.EdgesInto(ctx, dstID, edgeType)
}

func (e *pageEstate) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	e.count("by_ids")
	var out []asset.Asset
	for _, id := range ids {
		if a, ok := e.rows[id]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func (e *pageEstate) LineageSources(ctx context.Context, ids []string, typ string, limit int) ([]asset.Edge, bool, error) {
	e.count("lineage_sources")
	return e.fakeLineage.LineageSources(ctx, ids, typ, limit)
}

func (e *pageEstate) LineageTargets(ctx context.Context, ids []string, typ string, limit int) ([]asset.Edge, bool, error) {
	e.count("lineage_targets")
	return e.fakeLineage.LineageTargets(ctx, ids, typ, limit)
}

func (e *pageEstate) AnyConfirmedExposure(ctx context.Context, ids []string) (bool, error) {
	e.count("any_confirmed_exposure")
	return e.fakeLineage.AnyConfirmedExposure(ctx, ids)
}

func (e *pageEstate) BlastCorrelated(context.Context, string) error {
	e.count("blast_correlated")
	return nil
}

// BlastRadius walks one hop of the scripted out-edges, refusing a seed whose
// type no walk leaves, as asset.Service does.
func (e *pageEstate) BlastRadius(ctx context.Context, seedID string, _ int) (asset.BlastRadius, error) {
	e.count("blast_walk")
	seed, ok := e.rows[seedID]
	if !ok {
		return asset.BlastRadius{}, fmt.Errorf("BlastRadius: seed: %w", asset.ErrNotFound)
	}
	br := asset.BlastRadius{SeedID: seedID, Assets: []asset.Asset{seed}}
	if err := asset.BlastUnwalkable(seed.Type, seedID); err != nil {
		return br, fmt.Errorf("BlastRadius: %w", err)
	}
	for _, edge := range e.from[seedID] {
		br.Assets = append(br.Assets, e.rows[edge.DstID])
	}
	return br, nil
}

const pagePkg = "pkg:deb/ubuntu/linux-aws@1.0"

func newPageEstate() *pageEstate {
	seen := time.Now()
	rows := map[string]asset.Asset{
		pagePkg:  {ID: pagePkg, Type: "package", LastSeen: seen},
		"img-1":  {ID: "img-1", Type: "container_image", LastSeen: seen},
		"pod-1":  {ID: "pod-1", Type: "k8s_pod", AccountID: "1", LastSeen: seen},
		"role-a": {ID: "role-a", Type: "iam_role", AccountID: "1", LastSeen: seen, Metadata: map[string]string{"admin": "true", "last_used_days": "3"}},
		"i-1":    {ID: "i-1", Type: "ec2_instance", AccountID: "1", LastSeen: seen},
		"b-1":    {ID: "b-1", Type: "s3_bucket", AccountID: "1", LastSeen: seen},
		"b-2":    {ID: "b-2", Type: "s3_bucket", AccountID: "2", LastSeen: seen},
		"human":  {ID: "human", Type: "human_identity", Metadata: map[string]string{"mfa_enabled": "false"}},
	}
	edge := func(src, srcType, dst, typ string) asset.Edge {
		return asset.Edge{SrcID: src, SrcType: srcType, DstID: dst, EdgeType: typ}
	}
	return &pageEstate{
		rows:  rows,
		reads: map[string]int{},
		fakeLineage: fakeLineage{
			into: map[string][]asset.Edge{
				pagePkg:  {edge("img-1", "container_image", pagePkg, "runs_package")},
				"img-1":  {edge("pod-1", "k8s_pod", "img-1", "runs_image")},
				"role-a": {edge("human", "human_identity", "role-a", "federated_access")},
			},
			from: map[string][]asset.Edge{
				"pod-1":  {edge("pod-1", "k8s_pod", "internet", "exposed_to_internet")},
				"i-1":    {edge("i-1", "ec2_instance", "b-1", "can_access"), edge("i-1", "ec2_instance", "b-2", "can_access")},
				"role-a": {edge("role-a", "iam_role", "b-1", "can_access")},
			},
		},
	}
}

// pageRows is a page shaped like production's: ordered by finding id, with
// many findings on one package, one role and one host.
func pageRows() []finding.Finding {
	var rows []finding.Finding
	for i := range 12 {
		rows = append(rows, finding.Finding{ID: fmt.Sprintf("f-pkg-%02d", i), Source: "supply_chain", Type: "vulnerability",
			Severity: finding.SeverityHigh, CheckID: fmt.Sprintf("CVE-2026-%04d", i), ResourceType: "package", ResourceID: pagePkg})
	}
	for i := range 6 {
		rows = append(rows, finding.Finding{ID: fmt.Sprintf("f-role-%02d", i), Source: "ciem", Type: "ciem_privesc",
			Severity: finding.SeverityCritical, CheckID: fmt.Sprintf("iam:Technique%d", i), ResourceType: "iam_role", ResourceID: "role-a"})
		rows = append(rows, finding.Finding{ID: fmt.Sprintf("f-host-%02d", i), Source: "cspm", Type: "misconfiguration",
			Severity: finding.SeverityMedium, CheckID: fmt.Sprintf("aws-ec2-%d", i), ResourceType: "ec2_instance", ResourceID: "i-1"})
	}
	rows = append(rows, finding.Finding{ID: "f-missing", Source: "cspm", Type: "misconfiguration",
		Severity: finding.SeverityLow, CheckID: "aws-ec2-0", ResourceType: "ec2_instance", ResourceID: "i-gone"})
	return rows
}

func newPageService(e *pageEstate, now time.Time) *Service {
	blast := BlastRadius{Provider: e, Sweep: e}
	sc := SupplyChainExposure{Graph: e, Reach: fakeReach{hops: 1, ok: true}}
	svc := NewService(&fakeFindingWriter{}, &batchSignalFake{}, []Source{
		BaseSeverity{}, blast, sc, KEV{Deploy: sc},
		IdentityHygiene{Assets: e, Edges: e},
	},
		WithSafetyProvider(e),
		WithMustFixProviders(fakeReach{hops: 1, ok: true}, blast),
		WithSupplyChainReach(sc),
	)
	svc.now = func() time.Time { return now }
	return svc
}

// A page shares every read its findings repeat — the asset row, the safety
// edges, the identity reads, the package lineage and the blast walk — and
// scores exactly what each finding scored when it read everything itself.
func TestEnrichBatch_PageSharesRepeatedReads(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	rows := pageRows()

	before := newPageEstate()
	reference := newPageService(before, now)
	expected := make([]Score, len(rows))
	for i, f := range rows {
		// prepare without a page memo is the per-finding read path.
		p, err := reference.prepare(context.Background(), f, reference.scoringSources(context.Background(), []finding.Finding{f}))
		require.NoError(t, err)
		expected[i] = normalizeScore(p.score)
	}

	after := newPageEstate()
	candidate := newPageService(after, now)
	actual, err := candidate.EnrichBatch(context.Background(), rows)
	require.NoError(t, err)
	for i := range actual {
		actual[i] = normalizeScore(actual[i])
	}
	require.Equal(t, expected, actual, "sharing reads changes no score, factor or must-fix class")

	assert.Equal(t, 13, before.reads["blast_walk"], "alone, every finding on a walkable resource walks it")
	assert.Equal(t, 3, after.reads["blast_walk"], "one walk per walkable resource; the package is never walked")
	assert.Zero(t, after.reads["get"], "no resource's row is read on its own")
	assert.Equal(t, 1, after.reads["by_ids"], "every resource's row, a missing one included, in one read")
	assert.Equal(t, 72, before.reads["lineage_sources"], "alone, each package finding read its lineage six times")
	assert.Equal(t, 3, after.reads["lineage_sources"], "the page reads runs_package, depends_on and runs_image once")
	t.Logf("reads per page: %d before, %d after (%v → %v)", before.total(), after.total(), before.reads, after.reads)
	assert.Less(t, after.total()*4, before.total(), "the page reads at most a quarter of what its findings read alone")
}

// A failed read is not shared: the next finding on the resource reads again
// under its own context, as it would without the memo.
func TestPageRead_FailuresAreNotShared(t *testing.T) {
	prov := &pageEstate{}
	ctx := withPageMemo(context.Background())
	calls := 0
	fail := func() (int, error) { calls++; return 0, errors.New("read failed") }
	ok := func() (int, error) { calls++; return 7, nil }

	_, err := pageRead(ctx, prov, "op", "x", nil, fail)
	require.Error(t, err)
	n, err := pageRead(ctx, prov, "op", "x", nil, ok)
	require.NoError(t, err)
	assert.Equal(t, 7, n)
	n, _ = pageRead(ctx, prov, "op", "x", nil, fail)
	assert.Equal(t, 7, n, "an answer is shared")
	assert.Equal(t, 2, calls)

	_, _ = pageRead(ctx, prov, "op", "nf", isNotFound, func() (int, error) { calls++; return 0, asset.ErrNotFound })
	_, err = pageRead(ctx, prov, "op", "nf", isNotFound, ok)
	require.ErrorIs(t, err, asset.ErrNotFound, "a missing row is the read's answer")
	assert.Equal(t, 3, calls)

	_, _ = pageRead(ctx, &pageEstate{}, "op", "x", nil, ok)
	assert.Equal(t, 4, calls, "another provider never shares an answer")

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, _ = pageRead(cancelled, prov, "op", "c", nil, ok)
	_, _ = pageRead(ctx, prov, "op", "c", nil, ok)
	assert.Equal(t, 6, calls, "a read whose context ended is not kept")

	_, _ = pageRead(context.Background(), prov, "op", "x", nil, ok)
	assert.Equal(t, 7, calls, "no memo outside a page")
}

// fakeEngine counts the engine calls a blast walk makes.
type fakeEngine struct{ calls int }

func (e *fakeEngine) BlastRadiusCount(context.Context, string, int) (int, error) {
	e.calls++
	return 0, fmt.Errorf("BlastRadiusCount: %w", ErrBlastSeedUnloaded)
}

// A package the engine never loads is answered from the row the enrichment
// holds, with the answer the ClickHouse fallback gives it: the engine miss
// (an in-memory lookup) is no longer handed to ClickHouse or counted as a
// fallback. A seed the engine holds is still answered by the engine.
func TestBlastRadius_UnloadedSinkSeedSkipsClickHouse(t *testing.T) {
	for _, typ := range []string{"package", "elastic_ip", "iam_policy"} {
		t.Run(typ, func(t *testing.T) {
			e := newPageEstate()
			e.rows["seed"] = asset.Asset{ID: "seed", Type: typ, LastSeen: time.Now()}
			f := finding.Finding{ID: "f", ResourceID: "seed", ResourceType: typ}

			engine := &fakeEngine{}
			var fallbacks []string
			b := BlastRadius{Provider: e, Sweep: e, Counter: engine, Fallback: func(r string) { fallbacks = append(fallbacks, r) }}
			viaFallback, applied, err := b.Evaluate(context.Background(), f)
			require.NoError(t, err)
			require.True(t, applied)
			require.Equal(t, 1, engine.calls)
			require.Equal(t, 1, e.reads["blast_walk"])
			require.Equal(t, []string{BlastFallbackSeedUnloaded}, fallbacks)

			ctx := asset.WithCurrentRow(context.Background(), e.rows["seed"])
			held, applied, err := b.Evaluate(ctx, f)
			require.NoError(t, err)
			require.True(t, applied)
			assert.Equal(t, viaFallback, held, "the same unmeasured factor and reason")
			assert.Equal(t, 2, engine.calls, "the engine is asked first, as before")
			assert.Equal(t, 1, e.reads["blast_walk"], "ClickHouse is not walked")
			assert.Len(t, fallbacks, 1, "no fallback is counted")
		})
	}
	t.Run("a stale sweep still wins", func(t *testing.T) {
		row := asset.Asset{ID: "seed", Type: "package"}
		b := BlastRadius{Provider: newPageEstate(), Sweep: staleSweep{}, Counter: &fakeEngine{}}
		_, _, err := b.Evaluate(asset.WithCurrentRow(context.Background(), row), finding.Finding{ResourceID: "seed"})
		require.ErrorIs(t, err, asset.ErrBlastStale)
	})
}

// One finding alone is a page of one: its scoring source, KEV floor, fleet
// check and must-fix assessment walk the package's lineage once between them,
// where each used to walk it again.
func TestEnrich_OneFindingWalksItsLineageOnce(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	f := pageRows()[0]

	before := newPageEstate()
	reference := newPageService(before, now)
	want, err := reference.prepare(context.Background(), f, reference.scoringSources(context.Background(), []finding.Finding{f}))
	require.NoError(t, err)

	after := newPageEstate()
	got, err := newPageService(after, now).Enrich(context.Background(), f)
	require.NoError(t, err)
	require.Equal(t, normalizeScore(want.score), normalizeScore(got))
	assert.Equal(t, 6, before.reads["lineage_sources"])
	assert.Equal(t, 3, after.reads["lineage_sources"])
	assert.Equal(t, 2, before.reads["any_confirmed_exposure"])
	assert.Equal(t, 1, after.reads["any_confirmed_exposure"])
}

// flakyAccounts fails its first account breakdown, then answers one that
// caps a 20-node reach spread over two accounts.
type flakyAccounts struct{ calls int }

func (f *flakyAccounts) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	return asset.BlastRadius{}, errors.New("unused")
}

func (f *flakyAccounts) BlastRadiusAccounts(context.Context, string, int) (asset.BlastAccountCounts, error) {
	f.calls++
	if f.calls == 1 {
		return asset.BlastAccountCounts{}, errors.New("clickhouse: too many simultaneous queries")
	}
	return asset.BlastAccountCounts{Total: 20, ByAccount: map[string]int{"1": 10, "2": 10}}, nil
}

// A breakdown that failed to read leaves the engine count undiscounted for
// that finding alone: the page's next finding on the resource confirms it
// again, as it did before the page shared walks.
func TestBlastRadius_UnconfirmedBreakdownIsNotShared(t *testing.T) {
	ch := &flakyAccounts{}
	b := BlastRadius{Provider: ch, Sweep: coveredSweep{}, Counter: fakeCounter{count: 20}}
	page := withPageMemo(context.Background())
	f := finding.Finding{ID: "f", ResourceID: "r"}
	first, _, err := b.Evaluate(withBlastMemo(page), f)
	require.NoError(t, err)
	second, _, err := b.Evaluate(withBlastMemo(page), f)
	require.NoError(t, err)
	third, _, err := b.Evaluate(withBlastMemo(page), f)
	require.NoError(t, err)
	assert.Equal(t, 16, first.Points, "the failed confirmation scores the raw count of 20")
	assert.Equal(t, 10, second.Points, "the next finding confirms and is discounted")
	assert.Equal(t, second, third, "a confirmed answer is shared")
	assert.Equal(t, 2, ch.calls)
}

// countingOwners resolves through the real ResolveOwnership with no graph
// evidence, counting calls.
type countingOwners struct{ calls int }

func (o *countingOwners) ResolveOwner(_ context.Context, a asset.Asset, tagKeys []string) (asset.Ownership, error) {
	o.calls++
	return asset.ResolveOwnership(a, asset.OwnershipEvidence{}, tagKeys), nil
}

// The owner memo is keyed on what ResolveOwner reads, so a row that differs
// in any of those fields resolves on its own, and one that differs only in
// what it never reads (an IAM principal's policies) shares the answer.
func TestPageOwners_KeyIsWhatResolveOwnerReads(t *testing.T) {
	base := asset.Asset{ID: "r", Type: "iam_role", Tags: map[string]string{"team": "payments", "env": "prod"},
		Metadata: map[string]string{"policies": `[{"Statement":"..."}]`}}
	with := func(edit func(*asset.Asset)) asset.Asset {
		a := base
		a.Tags, a.Metadata = maps.Clone(base.Tags), maps.Clone(base.Metadata)
		edit(&a)
		return a
	}
	repo := asset.Asset{ID: "org/app", Type: "github_repo", Metadata: map[string]string{asset.MetaCodeowners: "* @org/core"}}
	repoOther := asset.Asset{ID: "org/app", Type: "github_repo", Metadata: map[string]string{asset.MetaCodeowners: "* @org/web"}}
	cases := []struct {
		name    string
		a, b    asset.Asset
		keysB   []string
		sharesB bool
	}{
		{"policies are not read", base, with(func(a *asset.Asset) { a.Metadata["policies"] = "other" }), nil, true},
		{"a non-owner tag is not read", base, with(func(a *asset.Asset) { a.Tags["env"] = "dev" }), nil, true},
		{"the owner tag", base, with(func(a *asset.Asset) { a.Tags["team"] = "identity" }), nil, false},
		{"the id", base, with(func(a *asset.Asset) { a.ID = "r2" }), nil, false},
		{"the type", repo, with(func(a *asset.Asset) { *a = repo; a.Type = "iam_role" }), nil, false},
		{"codeowners", repo, repoOther, nil, false},
		{"the tag keys", base, base, []string{"env"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := &countingOwners{}
			ctx := withPageMemo(context.Background())
			gotA, err := pageOwners{o}.ResolveOwner(ctx, c.a, nil)
			require.NoError(t, err)
			gotB, err := pageOwners{o}.ResolveOwner(ctx, c.b, c.keysB)
			require.NoError(t, err)
			wantB := asset.ResolveOwnership(c.b, asset.OwnershipEvidence{}, c.keysB)
			assert.Equal(t, asset.ResolveOwnership(c.a, asset.OwnershipEvidence{}, nil), gotA)
			assert.Equal(t, wantB, gotB, "the memo never changes the answer")
			want := 2
			if c.sharesB {
				want = 1
			}
			assert.Equal(t, want, o.calls)
		})
	}
}
