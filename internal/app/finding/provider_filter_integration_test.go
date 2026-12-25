//go:build integration

package finding_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/db"
)

// The provider filter against stored rows: every provider an asset carries
// finds its findings, a package takes the provider of what ships it (both,
// when an AWS image and a GitHub repository ship it), a single-provider
// source belongs to its provider whatever its resource, and what resolves to
// no listed provider is under unknown, never under none.
func TestProviderFilter_AgainstClickHouse(t *testing.T) {
	dsn := os.Getenv("TEST_CLICKHOUSE_URL")
	if dsn == "" {
		t.Skip("TEST_CLICKHOUSE_URL must name an isolated migrated database")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	ch, err := db.NewCH(ctx, dsn, 4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	p := "provider-" + uuid.NewString()
	t.Cleanup(func() {
		bg := context.Background()
		_ = ch.Exec(bg, "ALTER TABLE findings DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
		_ = ch.Exec(bg, "ALTER TABLE assets DELETE WHERE startsWith(id,?) SETTINGS mutations_sync=1", p)
		_ = ch.Exec(bg, "ALTER TABLE graph_edges DELETE WHERE startsWith(src_id,?) OR startsWith(dst_id,?) SETTINGS mutations_sync=1", p, p)
	})
	now := time.Now().Truncate(time.Second)
	repo := finding.NewCHRepo(ch)
	assets := asset.NewCHRepo(ch)

	res := func(name string) string { return p + "-" + name }
	require.NoError(t, assets.UpsertAssets(ctx, []asset.Asset{
		{ID: res("vm"), Type: "ec2_instance", Provider: asset.ProviderAWS, LastSeen: now},
		{ID: res("oci"), Type: "oci_instance", Provider: asset.ProviderOCI, LastSeen: now},
		{ID: res("zone"), Type: "cloudflare_zone", Provider: asset.ProviderCloudflare, LastSeen: now},
		{ID: res("okta"), Type: "okta_user", Provider: "okta", LastSeen: now},
		{ID: res("gws"), Type: "google_user", Provider: "google", LastSeen: now},
		{ID: res("image"), Type: "container_image", Provider: asset.ProviderAWS, LastSeen: now},
		{ID: res("repo"), Type: "github_repo", Provider: asset.ProviderGitHub, LastSeen: now},
		{ID: res("pkg-shared"), Type: "package", LastSeen: now},
		{ID: res("pkg-orphan"), Type: "package", LastSeen: now},
	}))
	require.NoError(t, assets.UpsertEdges(ctx, []asset.Edge{
		{SrcID: res("image"), SrcType: "container_image", DstID: res("pkg-shared"), DstType: "package", EdgeType: "runs_package"},
		{SrcID: res("repo"), SrcType: "github_repo", DstID: res("pkg-shared"), DstType: "package", EdgeType: "depends_on"},
	}))

	mk := func(id, source, check, resource string) finding.Finding {
		return finding.Finding{ID: res(id), Source: source, Type: "misconfiguration", Severity: finding.SeverityHigh,
			Title: p + " " + id, CheckID: check, ResourceID: resource, DetectedAt: now}
	}
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{
		mk("f-vm", "cspm", "aws-ec2-public-ip", res("vm")),
		mk("f-oci", "cspm", "oci-boot-volume-no-cmk", res("oci")),
		mk("f-zone", "cspm", "cloudflare-dns-cname-takeover-risk", res("zone")),
		mk("f-okta", "cspm", "okta-mfa-off", res("okta")),
		mk("f-gws", "cspm", "google-user-no-2sv", res("gws")),
		mk("f-shared", "supply_chain", "CVE-2026-0001", res("pkg-shared")),
		mk("f-orphan", "supply_chain", "CVE-2026-0002", res("pkg-orphan")),
		mk("f-gd", "aws_guardduty", "UnauthorizedAccess:IAMUser/Example", res("never-inventoried")),
		mk("f-gone", "cspm", "aws-s3-public", res("never-inventoried-bucket")),
		mk("f-nowhere", "cspm", "CVE-2026-0003", res("never-inventoried-host")),
	}))

	list := func(provider string) []string {
		t.Helper()
		fs, err := repo.List(ctx, finding.Filter{Provider: provider, Search: p, Limit: 100})
		require.NoError(t, err)
		var ids []string
		for _, f := range fs {
			ids = append(ids, f.ID[len(p)+1:])
		}
		return ids
	}
	require.ElementsMatch(t, []string{"f-vm", "f-shared", "f-gd", "f-gone"}, list("aws"),
		"an AWS asset, a package an AWS image ships, GuardDuty on any resource, and an AWS check on a resource never inventoried")
	require.ElementsMatch(t, []string{"f-shared"}, list("github"), "a package a repository depends on is GitHub's too")
	require.ElementsMatch(t, []string{"f-oci"}, list("oci"))
	require.ElementsMatch(t, []string{"f-zone"}, list("cloudflare"))
	require.ElementsMatch(t, []string{"f-okta"}, list("okta"))
	require.ElementsMatch(t, []string{"f-gws"}, list("google"))
	require.ElementsMatch(t, []string{"f-orphan", "f-nowhere"}, list(finding.ProviderUnknown),
		"a package nothing ships and a CVE on a resource never inventoried resolve to no provider")
}
