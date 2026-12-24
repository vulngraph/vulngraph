//go:build integration

package asset

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

func imageCommitCH(t *testing.T) (*CHRepo, string, context.Context) {
	t.Helper()
	if os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires isolated migrated ClickHouse")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	p := "imgcommit-" + uuid.NewString()[:8]
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "DELETE FROM assets WHERE position(id, ?) > 0 SETTINGS mutations_sync=1", p)
	})
	return NewCHRepo(ch), p, ctx
}

// The candidate read keeps live images whose newest name has a commit-shaped
// tag (bare or sha-<short>, not all digits), skips the images this connector
// checked recently (a match for 90 days, a miss for 14, a miss with no push
// time for one), and ignores another connector's checks.
func TestImageTagCandidates_AgainstClickHouse(t *testing.T) {
	repo, p, ctx := imageCommitCH(t)
	now := time.Now().UTC().Truncate(time.Second)
	img := func(tag, pushed string) Asset {
		meta := map[string]string{}
		if pushed != "" {
			meta[MetaPushedAt] = pushed
		}
		return Asset{ID: "image/" + p + "-" + tag, Name: "ghcr.io/example-corp/" + p + ":" + tag, Type: "container_image",
			Provider: ProviderAWS, LastSeen: now, Metadata: meta}
	}
	check := func(connector, tag, verdict string, seen time.Time, dated bool) Asset {
		id := "image/" + p + "-" + tag
		meta := map[string]string{MetaImageCommitConnector: connector, "target_id": id, MetaImageCommitVerdict: verdict}
		if dated {
			meta[MetaPushedAt] = "2026-05-01T00:00:00Z"
		}
		return Asset{ID: ImageCommitID(connector, id), Type: TypeDeclaredImageCommit, LastSeen: seen, Metadata: meta}
	}
	connA, connB := p+"-a", p+"-b"
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		img("c0ffee1", "2026-05-20T13:36:34Z"), img("sha-abc1234", ""), img("1234567", ""), img("latest", ""),
		img("aaa1111", ""), img("bbb2222", ""), img("ccc3333", ""), img("ddd4444", ""), img("eee5555", ""), img("fff6666", ""),
		{ID: "image/" + p + "-retag", Name: "ghcr.io/example-corp/" + p + ":abc9999", Type: "container_image", Provider: ProviderAWS, LastSeen: now},
		check(connA, "aaa1111", ImageCommitNoMatch, now.Add(-3*24*time.Hour), true),
		check(connA, "bbb2222", ImageCommitNoMatch, now.Add(-20*24*time.Hour), true),
		check(connA, "ccc3333", ImageCommitMatch, now.Add(-20*24*time.Hour), true),
		check(connB, "ddd4444", ImageCommitMatch, now, true),
		check(connA, "eee5555", ImageCommitNoMatch, now.Add(-3*24*time.Hour), false),
		check(connA, "fff6666", ImageCommitNoMatch, now.Add(-2*time.Hour), false),
	}))
	// The image is re-tagged: its newest name has no commit tag, so the older
	// one must not make it a candidate.
	time.Sleep(1100 * time.Millisecond)
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{{ID: "image/" + p + "-retag", Name: "ghcr.io/example-corp/" + p + ":latest",
		Type: "container_image", Provider: ProviderAWS, LastSeen: time.Now().UTC()}}))

	got, err := repo.ImageTagCandidates(ctx, connA, 1000)
	require.NoError(t, err)
	tags := map[string]ImageTagCandidate{}
	for _, c := range got {
		if strings.Contains(c.ImageID, p) {
			tags[c.Tag] = c
		}
	}
	require.ElementsMatch(t, []string{"c0ffee1", "sha-abc1234", "bbb2222", "ddd4444", "eee5555"}, slices.Collect(maps.Keys(tags)))
	require.Equal(t, "ghcr.io/example-corp/"+p, tags["c0ffee1"].Path)
	require.Equal(t, time.Date(2026, 5, 20, 13, 36, 34, 0, time.UTC), tags["c0ffee1"].PushedAt.UTC())

	rows, err := repo.ImageCommitChecks(ctx, []string{"image/" + p + "-aaa1111", "image/" + p + "-ddd4444"})
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, r := range rows {
		require.Contains(t, []string{connA, connB}, r.Metadata[MetaImageCommitConnector])
	}
}

// The coverage read counts each connector's listed repositories by their
// image-path coverage.
func TestRepoImageCoverage_AgainstClickHouse(t *testing.T) {
	repo, p, ctx := imageCommitCH(t)
	now := time.Now().UTC().Truncate(time.Second)
	conn := p + "-conn"
	gh := func(name, cov string) Asset {
		meta := map[string]string{"prov_connector_id": conn}
		if cov != "" {
			meta[MetaImageBuildCoverage] = cov
		}
		return Asset{ID: p + "-org/" + name, Name: name, Type: "github_repo", Provider: ProviderGitHub, LastSeen: now, Metadata: meta}
	}
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		gh("a", "complete"), gh("b", "complete"), gh("c", "partial"), gh("d", "unknown"), gh("e", ""), gh("f", "not_collected_archived"),
	}))
	got, err := repo.RepoImageCoverage(ctx)
	require.NoError(t, err)
	require.Equal(t, RepoImageCoverage{Read: 2, Partial: 1, Unread: 2}, got[conn])
}
