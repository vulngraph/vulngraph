//go:build integration

package clickhouse

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Migration 13 clears the 'kubernetes' provider legacy image scans stamped on
// package rows, and only there: a Kubernetes resource keeps it, and a package
// a real source named keeps its provider. Running it again changes nothing.
func TestPackageProviderLegacyIsClearedOnce(t *testing.T) {
	ctx, db, p := versionTestDB(t)
	_, err := p.UpTo(ctx, 12)
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, `INSERT INTO assets(id,type,name,provider,last_seen,synced_at) VALUES
		('pkg:npm/a@1','package','a','kubernetes',now64(9),now64(9)),
		('pkg:npm/b@1','package','b','github',now64(9),now64(9)),
		('pod-1','k8s_pod','pod-1','kubernetes',now64(9),now64(9))`)
	require.NoError(t, err)

	provider := func(id string) string {
		var v string
		require.NoError(t, db.QueryRowContext(ctx, "SELECT provider FROM assets FINAL WHERE id = ?", id).Scan(&v))
		return v
	}
	for range 2 {
		_, err = p.UpTo(ctx, 13)
		require.NoError(t, err)
		require.Empty(t, provider("pkg:npm/a@1"), "the legacy image-scan stamp is cleared")
		require.Equal(t, "github", provider("pkg:npm/b@1"), "a package source's provider stays")
		require.Equal(t, "kubernetes", provider("pod-1"), "a Kubernetes resource keeps its provider")
		_, err = p.DownTo(ctx, 12)
		require.NoError(t, err)
	}
}
