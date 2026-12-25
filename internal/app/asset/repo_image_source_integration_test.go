//go:build integration

package asset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The source read returns each asked image's OCI source row, newest version,
// and names which of the images a scan recorded; another image's row and an
// unscanned image stay out.
func TestImageSourceReads_AgainstClickHouse(t *testing.T) {
	repo, p, ctx := imageCommitCH(t)
	scanned, unscanned, other := "image/"+p+"-a", "image/"+p+"-b", "image/"+p+"-c"
	t.Cleanup(func() {
		_ = repo.ch.Exec(context.Background(), "DELETE FROM image_bases WHERE position(image_id, ?) > 0 SETTINGS mutations_sync=1", p)
	})
	row := func(imageID, repoName string) Asset {
		return Asset{ID: ImageSourceID(imageID), Name: repoName, Type: TypeDeclaredImageSource, LastSeen: time.Now().UTC(),
			Metadata: map[string]string{"target_id": imageID, "repo": repoName, MetaImageSourceOrigin: ImageSourceAnnotation}}
	}
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{row(scanned, "example-corp/old"), row(other, "example-corp/other")}))
	time.Sleep(1100 * time.Millisecond)
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{row(scanned, "example-corp/api")}))
	require.NoError(t, repo.UpsertImageBases(ctx, []ImageBase{{ImageID: scanned, BaseImageSource: "unknown", ScannedAt: time.Now()}}))

	sources, seen, err := repo.ImageSourceReads(ctx, []string{scanned, unscanned})
	require.NoError(t, err)
	require.Len(t, sources, 1)
	require.Equal(t, "example-corp/api", sources[scanned].Metadata["repo"], "the newest version of the row")
	require.Equal(t, map[string]bool{scanned: true}, seen)
}
