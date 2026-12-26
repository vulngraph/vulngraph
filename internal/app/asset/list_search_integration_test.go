//go:build integration

package asset

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// The Assets page reads against ClickHouse: each search shape, tag, owner,
// exposure tier, kind, running state, the name order, the footprint and
// facet reads, and that an address or tag search probes its skip index.
func TestCHRepo_AssetsPageReads(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	p := "pg-" + time.Now().Format("150405.000000") + "-"
	acctA, acctB := p+"acct-a", p+"acct-b"
	now := time.Now().Truncate(time.Second)
	web, eip, rds := p+"i-web", p+"eip", p+"rds"
	pkg, img, wl, repoID := p+"pkg:deb/debian/openssl@3.5.6", p+"image/sha256:aa", p+"ecs-svc", p+"org/repo"
	anchor := "aws:" + acctA
	hex := fmt.Sprintf("%08x", uint32(time.Now().UnixNano()))
	acctC := p + "acct-c"
	efs, bareFS := "arn:aws:elasticfilesystem:eu-west-1:"+acctC+":file-system/fs-"+hex+"aa", "fs-"+hex+"bb"
	role, lodash := p+"deploy", p+"pkg:npm/lodash@4.17.210"
	// An earlier deployment's image, linked only by a service whose latest
	// sweep resolved another image (MetaRunningImageIDs), and its package.
	oldImg, oldPkg, partialSvc := p+"image/sha256:bb", p+"pkg:deb/debian/zlib@1.3", p+"ecs-svc-partial"
	ids := []string{web, eip, rds, pkg, img, wl, repoID, anchor, efs, bareFS, role, lodash, oldImg, oldPkg, partialSvc}
	t.Cleanup(func() {
		in := "'" + strings.Join(ids, "','") + "'"
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id IN ("+in+")")
		_ = ch.Exec(ctx, "ALTER TABLE graph_edges DELETE WHERE src_id IN ("+in+") OR dst_id IN ("+in+")")
	})
	asset := func(a Asset) Asset { a.DiscoveredAt, a.LastSeen = now, now; return a }
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		asset(Asset{ID: web, Name: p + "web", Type: "ec2_instance", Provider: ProviderAWS, Region: "eu-west-1", AccountID: acctA,
			PrivateIP: "10.177.2.3", PublicIP: "203.0.113.77", Tags: map[string]string{"team": " Payments ", "env": "prod"}}),
		asset(Asset{ID: eip, Name: p + "eip", Type: "elastic_ip", Provider: ProviderAWS, Region: "eu-west-1", AccountID: acctA,
			PrivateIP: "10.177.9.9", PublicIP: "203.0.113.78", Metadata: map[string]string{"instance_id": web},
			Tags: map[string]string{"team": "@acme/Jane@Example.com"}}),
		asset(Asset{ID: rds, Name: p + "rds", Type: "rds_instance", Provider: ProviderAWS, Region: "us-east-1", AccountID: acctB,
			PrivateIP: "10.178.0.5", Tags: map[string]string{"owner": "@acme/Data"}}),
		asset(Asset{ID: pkg, Name: p + "openssl", Type: "package", Metadata: map[string]string{"version": "3.5.6"}}),
		asset(Asset{ID: img, Name: p + "registry.example/app:v1", Type: "container_image", Provider: ProviderAWS}),
		asset(Asset{ID: wl, Name: p + "svc", Type: "ecs_service", Provider: ProviderAWS, AccountID: acctA}),
		asset(Asset{ID: repoID, Name: p + "org/repo", Type: "github_repo", Provider: ProviderGitHub}),
		asset(Asset{ID: anchor, Name: "payments-prod", Type: "cloud_account", Provider: ProviderAWS, AccountID: acctA}),
		asset(Asset{ID: efs, Name: "shared", Type: "efs_file_system", Provider: ProviderAWS, AccountID: acctC}),
		asset(Asset{ID: bareFS, Name: "scratch", Type: "fsx_file_system", Provider: ProviderAWS, AccountID: acctC}),
		asset(Asset{ID: role, Name: "deploy", Type: "iam_role", Provider: ProviderAWS, AccountID: acctC,
			Tags: map[string]string{"owner": " Jane.Doe@Example.com "}}),
		asset(Asset{ID: lodash, Name: p + "lodash", Type: "package", Metadata: map[string]string{"version": "4.17.210"}}),
		asset(Asset{ID: oldImg, Name: p + "registry.example/app:v0", Type: "container_image", Provider: ProviderAWS}),
		asset(Asset{ID: oldPkg, Name: p + "zlib", Type: "package", Metadata: map[string]string{"version": "1.3"}}),
		asset(Asset{ID: partialSvc, Name: p + "svc-partial", Type: "ecs_service", Provider: ProviderAWS,
			Metadata: map[string]string{MetaRunningImageIDs: img}}),
	}))
	require.NoError(t, repo.UpsertEdges(ctx, []Edge{
		{SrcID: img, SrcType: "container_image", DstID: pkg, DstType: "package", EdgeType: "runs_package"},
		{SrcID: repoID, SrcType: "github_repo", DstID: pkg, DstType: "package", EdgeType: "depends_on"},
		{SrcID: wl, SrcType: "ecs_service", DstID: img, DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: partialSvc, SrcType: "ecs_service", DstID: img, DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: partialSvc, SrcType: "ecs_service", DstID: oldImg, DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: oldImg, SrcType: "container_image", DstID: oldPkg, DstType: "package", EdgeType: "runs_package"},
		{SrcID: web, SrcType: "ec2_instance", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet",
			Properties: map[string]string{EdgePropPublicAccess: PublicAccessPossible}},
		{SrcID: rds, SrcType: "rds_instance", DstID: "internet", DstType: "internet", EdgeType: "exposed_to_internet",
			Properties: map[string]string{EdgePropPublicAccess: PublicAccessConfirmed}},
	}))

	accounts := []string{acctA, acctB}
	list := func(f Filter) []string {
		t.Helper()
		rows, err := repo.List(ctx, f)
		require.NoError(t, err, "%+v", f)
		out := []string{}
		for _, a := range rows {
			out = append(out, a.ID)
		}
		return out
	}
	term := func(s string) SearchTerm {
		t.Helper()
		st, err := ParseSearch(s)
		require.NoError(t, err)
		return st
	}

	require.ElementsMatch(t, []string{web}, list(Filter{Term: term("10.177.2.3"), Accounts: accounts}))
	require.ElementsMatch(t, []string{eip}, list(Filter{Term: term("203.0.113.78"), Accounts: accounts}), "an Elastic IP by its public address")
	require.ElementsMatch(t, []string{web, eip}, list(Filter{Term: term("10.177.0.0/16"), Accounts: accounts}))
	require.ElementsMatch(t, []string{web, eip, rds}, list(Filter{Term: term("10.176.0.0/14"), Accounts: accounts}), "a range wider than /16 probes the /8 token")
	require.ElementsMatch(t, []string{web}, list(Filter{Term: term("10.177.2.0/24"), Accounts: accounts}))
	require.Empty(t, list(Filter{Term: term("10.179.0.0/16"), Accounts: accounts}))
	require.ElementsMatch(t, []string{web}, list(Filter{Term: term(web)}), "an id")
	require.ElementsMatch(t, []string{pkg}, list(Filter{Term: term(p + "openssl@3.5.6")}))
	require.Empty(t, list(Filter{Term: term(p + "openssl@3.5.7")}), "another version")
	require.Empty(t, list(Filter{Term: term(p + "lodash@4.17.21")}), "4.17.21 is not a prefix match of 4.17.210")
	require.ElementsMatch(t, []string{lodash}, list(Filter{Term: term(p + "lodash@4.17.210")}))
	// An AWS id finds the asset keyed by its ARN and the one keyed bare.
	require.ElementsMatch(t, []string{efs}, list(Filter{Term: term("fs-" + hex + "aa")}))
	require.ElementsMatch(t, []string{bareFS}, list(Filter{Term: term("fs-" + hex + "bb")}))
	// An ARN finds a bare-keyed asset in its own account only.
	require.ElementsMatch(t, []string{role}, list(Filter{Term: term("arn:aws:iam::" + acctC + ":role/" + role)}))
	require.Empty(t, list(Filter{Term: term("arn:aws:iam::" + acctA + ":role/" + role)}), "another account's role of that name")
	require.ElementsMatch(t, []string{repoID}, list(Filter{Term: term(p + "org/repo")}))
	require.ElementsMatch(t, []string{img}, list(Filter{Term: term(p + "registry.example/app:v1")}))

	require.ElementsMatch(t, []string{web}, list(Filter{Tags: []TagFilter{{Key: "team", Value: " Payments ", HasValue: true}}, Accounts: accounts}))
	require.ElementsMatch(t, []string{rds}, list(Filter{Tags: []TagFilter{{Key: "owner"}}, Accounts: accounts}))
	require.Empty(t, list(Filter{Tags: []TagFilter{{Key: "team", Value: "payments", HasValue: true}}, Accounts: accounts}), "a tag value is exact")
	// The owner filter's candidates: TagOwner then NormalizeOwner, folded, in
	// SQL (an untagged repository or declared asset would be a candidate too;
	// none is in these accounts). Lister resolves the candidates in Go.
	keys := DefaultOwnerTagKeys
	require.ElementsMatch(t, []string{web}, list(Filter{Owner: OwnerFilter{Team: "payments", Keys: keys}, Accounts: accounts}))
	require.ElementsMatch(t, []string{rds}, list(Filter{Owner: OwnerFilter{Team: "data", Keys: keys}, Accounts: accounts}))
	// An email owner tag is its canonical key, whichever form the filter names.
	for _, team := range []string{"jane.doe", "Jane.Doe@example.com"} {
		require.ElementsMatch(t, []string{role}, list(Filter{Owner: OwnerFilter{Team: team, Keys: keys}, Accounts: []string{acctC}}), team)
	}
	require.ElementsMatch(t, []string{eip}, list(Filter{Owner: OwnerFilter{Team: NormalizeOwner("@acme/Jane@Example.com"), Keys: keys}, Accounts: accounts}),
		"a handle carrying an email reduces in SQL as NormalizeOwner does in Go")
	require.ElementsMatch(t, []string{web}, list(Filter{Owner: OwnerFilter{Team: "billing", Keys: keys,
		MatchKeys: []string{"billing", "payments"}}, Accounts: accounts}), "an alias group matches every label")

	require.ElementsMatch(t, []string{rds}, list(Filter{Exposure: PublicAccessConfirmed, Accounts: accounts}))
	require.ElementsMatch(t, []string{web}, list(Filter{Exposure: PublicAccessPossible, Accounts: accounts}))
	require.ElementsMatch(t, []string{web, rds}, list(Filter{Exposed: true, Accounts: accounts}))

	require.ElementsMatch(t, []string{pkg, img, lodash, oldImg, oldPkg}, list(Filter{Kind: KindSoftware, Search: p}))
	require.ElementsMatch(t, []string{repoID}, list(Filter{Kind: KindCode, Search: p}))
	require.ElementsMatch(t, []string{pkg, img}, list(Filter{Running: RunningFilter{State: RunningYes}, Search: p}))
	require.ElementsMatch(t, []string{lodash, oldImg, oldPkg}, list(Filter{Running: RunningFilter{State: RunningUnknown}, Search: p}),
		"installed nowhere recorded is unknown, and so is an image (and its package) only an unconfirmed edge links")
	require.Empty(t, list(Filter{Running: RunningFilter{State: RunningNo, NoMeasurable: true}, Search: p}),
		"an unconfirmed link is not a stopped image")
	require.ElementsMatch(t, []string{web, eip}, list(Filter{Regions: []string{"eu-west-1"}, Accounts: accounts, Kind: KindResource}))
	require.Len(t, list(Filter{Accounts: accounts, SeenWithin: time.Hour}), 5)

	// The name order resumes from its cursor.
	first, err := repo.List(ctx, Filter{Accounts: accounts, Sort: SortName, Limit: 2})
	require.NoError(t, err)
	require.Len(t, first, 2)
	rest, err := repo.List(ctx, Filter{Accounts: accounts, Sort: SortName, Cursor: EncodeNameCursor(first[1])})
	require.NoError(t, err)
	var names []string
	for _, a := range append(first, rest...) {
		names = append(names, a.Name)
	}
	require.IsNonDecreasing(t, names)
	require.Len(t, names, 5)

	matching, truncated, err := repo.MatchingIDs(ctx, Filter{Accounts: accounts}, 3)
	require.NoError(t, err)
	require.Len(t, matching, 3)
	require.True(t, truncated)
	scan, err := repo.ListScan(ctx, Filter{Accounts: accounts}, MaxListScan)
	require.NoError(t, err)
	require.Len(t, scan, 5)

	runners, err := repo.PackageRunnerCounts(ctx, []string{pkg})
	require.NoError(t, err)
	byType := map[string]int{}
	for _, rc := range runners[pkg] {
		byType[rc.Type] = rc.Count
	}
	require.Equal(t, map[string]int{"container_image": 1, "github_repo": 1}, byType)
	running, err := repo.PackageRunningImages(ctx, []string{pkg, oldPkg})
	require.NoError(t, err)
	require.Equal(t, ImageRuns{Running: 1}, running[pkg])
	require.Equal(t, ImageRuns{Unconfirmed: 1}, running[oldPkg])
	workloads, err := repo.ImageWorkloads(ctx, []string{img, oldImg})
	require.NoError(t, err)
	require.Equal(t, 2, workloads[img].Count, "the partial service resolved this image, so it confirms it")
	require.ElementsMatch(t, []string{wl, partialSvc}, workloads[img].Sample)
	require.Zero(t, workloads[img].Unconfirmed)
	require.Zero(t, workloads[oldImg].Count)
	require.Empty(t, workloads[oldImg].Sample)
	require.Equal(t, 1, workloads[oldImg].Unconfirmed)

	dims, err := repo.FacetDims(ctx)
	require.NoError(t, err)
	require.Equal(t, 4, dims.ByAccount[acctA], "web, eip, the service and the anchor")
	require.Positive(t, dims.ByKind[string(KindSoftware)])
	require.GreaterOrEqual(t, dims.Total, 8)
	vals, _, err := repo.TagValueFacets(ctx, "team", "")
	require.NoError(t, err)
	require.Contains(t, vals, FacetCount{Value: " Payments ", Count: countOf(vals, " Payments ")})
	byKind, err := repo.OwnerFacets(ctx, keys)
	require.NoError(t, err)
	owners := byKind[""].Items
	require.Positive(t, countOf(owners, "data"))
	require.Positive(t, countOf(owners, "jane.doe"), "an email owner tag is counted under its canonical key")
	require.Zero(t, countOf(owners, "jane.doe@example.com"))
	require.Positive(t, countOf(owners, "jane"), "the facet folds a handle carrying an email to its local part")
	require.Zero(t, countOf(owners, "jane@example.com"))
	tagKeys, err := repo.TagKeyFacets(ctx)
	require.NoError(t, err)
	// Each kind counts only its own assets: a kind's per-kind list and
	// dimensions never exceed the estate's, and the kinds' totals add up.
	sum := 0
	for _, k := range Kinds {
		sum += dims.Kinds[k].Total
		for acct, n := range dims.Kinds[k].ByAccount {
			require.LessOrEqual(t, n, dims.ByAccount[acct])
		}
		require.Contains(t, tagKeys, k)
		require.Equal(t, dims.ByKind[string(k)], dims.Kinds[k].Total)
	}
	require.GreaterOrEqual(t, sum, dims.Total, "an asset whose type changed may hold a row in two kinds")
	require.Positive(t, dims.Kinds[KindSoftware].Total)
	require.Zero(t, dims.Kinds[KindResource].ByType["package"], "a package is never counted in the resource tab")
	names2, err := repo.AccountNames(ctx)
	require.NoError(t, err)
	require.Equal(t, "payments-prod", names2[acctA])

	// An address and a tag search probe their skip index: the candidate read
	// (which ClickHouse runs before the page query) names it in its plan.
	for f, index := range map[*Filter]string{
		{Term: term("10.177.2.3")}:                                     "idx_ip_tokens",
		{Term: term("10.177.0.0/16")}:                                  "idx_ip_tokens",
		{Tags: []TagFilter{{Key: "team", Value: "x", HasValue: true}}}: "idx_tag_pairs",
		{Tags: []TagFilter{{Key: "team"}}}:                             "idx_tag_keys",
	} {
		var probed bool
		for _, p := range listPreds(*f) {
			if p.index == "" {
				continue
			}
			plan := explain(t, ctx, ch, fmt.Sprintf(indexedAssetIDs, p.index), p.indexArgs)
			require.Contains(t, plan, "Name: "+index, "%+v must probe %s:\n%s", *f, index, plan)
			probed = true
		}
		require.True(t, probed, "%+v has an indexed predicate", *f)
	}
}

// ClickHouse's set-size refusal is the code setLimitErr maps: an IN set past
// max_bytes_in_set under set_overflow_mode throw is ErrFilterSetTooLarge.
func TestCHRepo_SetOverflowIsFilterSetTooLarge(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	qCtx := ch.WithQuerySettings(ctx, map[string]any{"max_bytes_in_set": 1000, "set_overflow_mode": "throw"})
	err = ch.Select(qCtx, func(rows driver.Rows) error {
		for rows.Next() {
		}
		return rows.Err()
	}, "SELECT number FROM numbers(10) WHERE number IN (SELECT number FROM numbers(100000))")
	require.Error(t, err)
	require.ErrorIs(t, setLimitErr(err), ErrFilterSetTooLarge, "%v", err)
}

func countOf(vals []FacetCount, v string) int {
	for _, fc := range vals {
		if fc.Value == v {
			return fc.Count
		}
	}
	return 0
}

func explain(t *testing.T, ctx context.Context, ch *db.CH, query string, args []any) string {
	t.Helper()
	var b strings.Builder
	err := ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			b.WriteString(line + "\n")
		}
		return rows.Err()
	}, "EXPLAIN indexes = 1 "+query, args...)
	require.NoError(t, err)
	return b.String()
}
