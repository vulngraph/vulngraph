package asset

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMatchedOn(t *testing.T) {
	web := Asset{ID: "i-0abc1234", Name: "web-1", Type: "ec2_instance", PrivateIP: "10.1.2.3", PublicIP: "54.1.2.3",
		Domain: "web.example.com", Endpoint: "https://web.example.com/health"}
	eip := Asset{ID: "eipalloc-1", Type: "elastic_ip", PublicIP: "54.9.9.9", PrivateIP: "10.9.9.9",
		Metadata: map[string]string{"instance_id": "i-0abc1234"}}
	detached := Asset{ID: "eipalloc-2", Type: "elastic_ip", PublicIP: "54.8.8.8"}
	pkg := Asset{ID: "pkg:deb/debian/openssl@3.5.6", Name: "openssl", Type: "package"}
	repo := Asset{ID: "vulngraph/vulngraph", Name: "vulngraph/vulngraph", Type: "github_repo"}
	img := Asset{ID: "image/sha256:" + hex64, Name: "registry.example/app:v1", Type: "container_image"}
	for _, tc := range []struct {
		search string
		a      Asset
		want   string
	}{
		{"", web, ""},
		{"10.1.2.3", web, "matched private IP 10.1.2.3"},
		{"54.1.2.3", web, "matched public IP 54.1.2.3"},
		{"10.9.9.9", web, ""},
		{"10.1.0.0/16", web, "matched private IP 10.1.2.3 in 10.1.0.0/16"},
		{"54.0.0.0/8", web, "matched public IP 54.1.2.3 in 54.0.0.0/8"},
		{"54.9.9.9", eip, "matched public IP 54.9.9.9 (Elastic IP attached to i-0abc1234)"},
		{"10.9.9.9", eip, "matched private IP 10.9.9.9 (Elastic IP attached to i-0abc1234)"},
		{"54.8.8.8", detached, "matched public IP 54.8.8.8 (Elastic IP)"},
		{"i-0abc1234", web, "matched ID i-0abc1234"},
		{"fs-0abc1234", Asset{ID: "arn:aws:elasticfilesystem:eu-west-1:111:file-system/fs-0abc1234"},
			"matched ID fs-0abc1234 in arn:aws:elasticfilesystem:eu-west-1:111:file-system/fs-0abc1234"},
		{"arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc1234", web, "matched ID i-0abc1234 (the ARN's resource)"},
		{"openssl@3.5.6", pkg, "matched package openssl@3.5.6"},
		{"vulngraph/vulngraph", repo, "matched repository vulngraph/vulngraph"},
		{"sha256:" + hex64, img, "matched image digest sha256:0123456789ab…"},
		{"registry.example/app:v1", img, "matched image registry.example/app:v1"},
		{"web.example.com", web, "matched DNS name web.example.com"},
		{"web-1", web, "matched name web-1"},
		{"health", web, "matched endpoint https://web.example.com/health"},
		{"nothing-here", web, ""},
	} {
		term, err := ParseSearch(tc.search)
		require.NoError(t, err)
		require.Equal(t, tc.want, MatchedOn(term, tc.a), "%q on %s", tc.search, tc.a.ID)
	}
}

// The index expressions the queries probe are the ones the migration built,
// text for text: ClickHouse uses a skip index only for the identical
// expression, and a drift between them silently turns every probe into a
// full scan.
func TestSearchIndexExpressionsMatchMigration(t *testing.T) {
	b, err := os.ReadFile("../../../migrations/clickhouse/00014_asset_search_indexes.sql")
	require.NoError(t, err)
	sql := string(b)
	for name, expr := range map[string]string{
		"idx_ip_tokens": ipTokensExpr, "idx_tag_pairs": tagPairsExpr, "idx_tag_keys": tagKeysExpr,
	} {
		require.Contains(t, sql, "ADD INDEX IF NOT EXISTS "+name+" "+expr+" TYPE bloom_filter", name)
	}
}

// Each indexed search reaches the key query through the candidate subquery
// on the index expression, so the probe uses the index; every other search
// stays a predicate on the scanned row.
func TestSearchPredicatesUseTheIndex(t *testing.T) {
	for search, want := range map[string]string{
		"10.1.2.3":               "has(" + ipTokensExpr + ", ?)",
		"10.1.0.0/16":            "has(" + ipTokensExpr + ", ?)",
		"arn:aws:s3:::my-bucket": "id IN (?, ?)",
		"sha256:" + hex64:        "id IN (?, ?)",
	} {
		term, err := ParseSearch(search)
		require.NoError(t, err)
		q, args, err := listQuery(Filter{Term: term})
		require.NoError(t, err)
		require.Contains(t, q, "FROM assets AS raw WHERE id IN (SELECT id FROM assets WHERE "+want+")", search)
		require.NotContains(t, q, "FROM assets FINAL", "%s: an indexed search never reads the table through FINAL", search)
		require.Equal(t, strings.Count(q, "?"), len(args), search)
	}
	for _, search := range []string{"2001:db8::/32", "prod", "openssl@3.5", "vulngraph/vulngraph", "nginx:1.25", "api.example.com", "i-0abc1234"} {
		term, err := ParseSearch(search)
		require.NoError(t, err)
		q, args, err := listQuery(Filter{Term: term})
		require.NoError(t, err)
		require.Contains(t, q, "FROM assets AS raw WHERE 1 GROUP BY id", search)
		require.NotContains(t, q, "FROM assets FINAL", "%s: a page filter selects its keys by argMax, never FINAL", search)
		require.Equal(t, strings.Count(q, "?"), len(args), search)
	}
}

// The default page (kind=resource) never groups the whole table: a kind or
// type alone is read through FINAL, whose primary key prunes on type; with a
// filter off the sort key the argMax group reads only the kind's stored rows,
// its type predicate in the inner WHERE before the GROUP BY. (Without either,
// the default page grouped every row: 3M rows and 541 MiB on a 3M-row table.)
// The predicate is re-checked on the collapsed row, and its args bind first.
func TestPageKeysPruneByTypeBeforeTheGroup(t *testing.T) {
	for _, f := range []Filter{{Kind: KindResource}, {Kind: KindResource, Sort: SortName}, {Kind: KindCode, Type: "github_repo"}} {
		q, _, err := listQuery(f)
		require.NoError(t, err)
		require.Contains(t, q, "FROM assets FINAL WHERE "+inventoryReadCond+" AND "+kindCond(f.Kind), "%+v", f)
		require.NotContains(t, q, "GROUP BY id) WHERE", "%+v reads no argMax group", f)
	}

	q, args, err := listQuery(Filter{Kind: KindResource, Accounts: []string{"111"}})
	require.NoError(t, err)
	require.Contains(t, q, "FROM assets AS raw WHERE "+kindCondOn("raw.type", KindResource)+" GROUP BY id) WHERE "+inventoryReadCond+" AND "+kindCond(KindResource))
	require.NotContains(t, q, "WHERE 1 GROUP BY id")
	require.Equal(t, []any{"111", assetPageLimit}, args)

	q, _, err = listQueryN(Filter{Kind: KindResource}, MaxListScan, true)
	require.NoError(t, err)
	require.Contains(t, q, "FROM assets AS raw WHERE "+kindCondOn("raw.type", KindResource)+" GROUP BY id)", "the environment scan prunes its group too")

	q, args, err = listQuery(Filter{Kind: KindSoftware, Type: "package", Term: mustSearch(t, "10.1.2.3")})
	require.NoError(t, err)
	require.Contains(t, q, "FROM assets AS raw WHERE "+kindCondOn("raw.type", KindSoftware)+" AND raw.type = ? AND id IN (SELECT id FROM assets WHERE has(")
	require.Equal(t, "package", args[0], "the key args bind before the index probe's")
	require.Equal(t, "10.1.2.3", args[1])
	require.Equal(t, strings.Count(q, "?"), len(args))
}

// The CIDR token is the coarsest address-index prefix covering the range.
// An AWS id is matched however the asset is keyed: bare (an EC2 instance),
// as an ARN's path suffix (EFS, FSx) or as its colon suffix.
func TestCloudIDMatchesEveryKeyingStyle(t *testing.T) {
	p, ok := searchPred(mustSearch(t, "fs-0abc1234"))
	require.True(t, ok)
	require.Equal(t, "(id = ? OR endsWith(id, ?) OR endsWith(id, ?))", p.cond)
	require.Equal(t, []any{"fs-0abc1234", "/fs-0abc1234", ":fs-0abc1234"}, p.args)
	for _, id := range []string{"fs-0abc1234", "arn:aws:elasticfilesystem:r:1:file-system/fs-0abc1234",
		"arn:aws:fsx:r:1:file-system/fs-0abc1234", "arn:aws:service:r:1:fs-0abc1234"} {
		matched := id == p.args[0] || strings.HasSuffix(id, p.args[1].(string)) || strings.HasSuffix(id, p.args[2].(string))
		require.True(t, matched, id)
	}
	require.False(t, strings.HasSuffix("arn:aws:x:r:1:thing/xfs-0abc1234", p.args[1].(string)), "a longer id is another id")
}

// An ARN finds the asset keyed by its resource id only in its own account,
// and an S3 bucket name only among buckets: never another account's or
// type's asset of the same bare name.
func TestARNPredicateScopesTheBareName(t *testing.T) {
	p := arnPred("arn:aws:iam::111:role/deploy")
	require.Equal(t, "(id = ? OR (id = ? AND account_id = ?))", p.cond)
	require.Equal(t, []any{"arn:aws:iam::111:role/deploy", "deploy", "111"}, p.args)
	p = arnPred("arn:aws:s3:::my-bucket")
	require.Equal(t, "(id = ? OR (id = ? AND type = 's3_bucket'))", p.cond)
	p = arnPred("arn:aws:s3:::my-bucket/logs/report.csv")
	require.Equal(t, []any{"arn:aws:s3:::my-bucket/logs/report.csv", "my-bucket"}, p.args, "an object ARN names its bucket, never a bucket called report.csv")
	p = arnPred("arn:aws:route53:::hostedzone/Z1")
	require.Equal(t, "id = ?", p.cond, "no account and not S3: the whole ARN only")
}

// A version matches up to the purl's qualifier, subpath or end, never as a
// prefix of a longer version.
func TestPurlVersionPattern(t *testing.T) {
	re := regexp.MustCompile(purlVersionPattern("4.17.21"))
	for id, want := range map[string]bool{
		"pkg:npm/lodash@4.17.21":                  true,
		"pkg:npm/lodash@4.17.21?arch=x":           true,
		"pkg:npm/lodash@4.17.21#sub":              true,
		"pkg:npm/lodash@4.17.210":                 false,
		"pkg:npm/lodash@4.17.2":                   false,
		"pkg:npm/lodash@14.17.21":                 false,
		"pkg:deb/debian/openssl@4.17.21?distro=x": true,
	} {
		require.Equal(t, want, re.MatchString(id), id)
	}
	go1 := regexp.MustCompile(purlVersionPattern("v1.0.0+incompatible"))
	require.True(t, go1.MatchString("pkg:golang/x/y@v1.0.0%2Bincompatible"))
	require.True(t, go1.MatchString("pkg:golang/x/y@v1.0.0+incompatible"))
}

func TestIPv4PrefixToken(t *testing.T) {
	for cidr, want := range map[string]string{
		"10.1.2.0/24": "10.1.2.", "10.1.2.3/32": "10.1.2.", "10.1.2.128/25": "10.1.2.",
		"10.1.0.0/16": "10.1.", "10.1.0.0/20": "10.1.", "10.0.0.0/8": "10.", "10.0.0.0/12": "10.",
	} {
		term, err := ParseSearch(cidr)
		require.NoError(t, err)
		require.Equal(t, want, ipv4PrefixToken(term.Prefix), cidr)
	}
}
