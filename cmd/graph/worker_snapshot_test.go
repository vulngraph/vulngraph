package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSnapshotMirror_UnsetKeepsTheLocalSnapshot: with no bucket configured
// nothing new is built and nothing is required, so Compose, the Helm chart and
// local dev behave as before.
func TestSnapshotMirror_UnsetKeepsTheLocalSnapshot(t *testing.T) {
	m, err := snapshotMirror(context.Background(), envMap(nil))
	require.NoError(t, err)
	assert.Nil(t, m)
}

func TestSnapshotMirror_BucketWithRegionBuildsTheMirror(t *testing.T) {
	m, err := snapshotMirror(context.Background(), envMap(map[string]string{
		"GRAPH_SNAPSHOT_S3_BUCKET": "bucket-placeholder",
		"GRAPH_SNAPSHOT_S3_REGION": "us-east-1",
	}))
	require.NoError(t, err)
	assert.NotNil(t, m)
}

// TestSnapshotMirror_BucketWithoutRegionFailsTheBoot: a mirror the operator
// asked for must not silently be absent.
func TestSnapshotMirror_BucketWithoutRegionFailsTheBoot(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_CONFIG_FILE", missing)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", missing)
	_, err := snapshotMirror(context.Background(), envMap(map[string]string{"GRAPH_SNAPSHOT_S3_BUCKET": "bucket-placeholder"}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GRAPH_SNAPSHOT_S3_REGION")
}
