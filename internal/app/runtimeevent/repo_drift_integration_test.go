//go:build integration

package runtimeevent

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The newest stored set wins, only asked hashes come back, and an image with
// no set is absent rather than empty.
func TestCHRepo_ImageExecutables(t *testing.T) {
	repo, ch, cluster := testRepo(t)
	ctx := context.Background()
	img := fmt.Sprintf("image/sha256:%s", cluster)
	t.Cleanup(func() {
		require.NoError(t, ch.Exec(ctx, "ALTER TABLE image_executables DELETE WHERE image_id = ? SETTINGS mutations_sync=1", img))
	})
	at := time.Now()
	require.NoError(t, repo.recordImageExecutables(ctx, img, []uint64{1, 2, 1 << 63}, false, "image walk incomplete", at))
	require.NoError(t, repo.recordImageExecutables(ctx, img, []uint64{2, 3, 1 << 63}, true, "", at.Add(time.Second)))

	got, err := repo.Present(ctx, []string{img, img + "-never"}, []uint64{1, 3, 1 << 63, 9})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.True(t, got[img].Complete)
	require.Equal(t, map[uint64]bool{3: true, 1 << 63: true}, got[img].Present)
}
