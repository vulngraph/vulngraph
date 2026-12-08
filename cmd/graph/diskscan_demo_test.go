package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/diskscan/envelope"
	"github.com/vulngraph/vulngraph/internal/collect/demo"
	"github.com/vulngraph/vulngraph/internal/jobs"
	engine "github.com/vulngraph/vulngraph/internal/scanner/diskscan"
)

func demoAccess() envelope.Access {
	return envelope.Access{ConnectorID: "c-demo", Type: "demo", Config: map[string]string{}, ExpiresAt: time.Now().Add(time.Hour)}
}

// Only a sealed demo envelope yields the bundled-image cloud, and that cloud
// can read existing snapshots but never create one.
func TestOpenDemoServesBundledImagesAndCannotCreate(t *testing.T) {
	d := &diskClouds{key: testEnvKey()}
	acc, err := d.Open(context.Background(), "c-demo", "run-1", sealFor(t, demoAccess()))
	require.NoError(t, err)
	require.IsType(t, demoDiskCloud{}, acc.Cloud)

	snaps, err := acc.Cloud.Provider(jobs.DiskOptIns{}).ListReusable(context.Background(), engine.VolumeRef{VolumeID: demo.DiskVolumeDebian})
	require.NoError(t, err)
	require.Len(t, snaps, 1)

	_, err = acc.Cloud.Snapshotter(engine.OptIn{})
	require.ErrorIs(t, err, engine.ErrNotAuthorized)
}

// A cloud connector never gets the bundled-image provider, whatever volume it names.
func TestOpenNonDemoNeverGetsTheDemoProvider(t *testing.T) {
	d := &diskClouds{key: testEnvKey()}
	acc, err := d.Open(context.Background(), "c1", "run-1", sealFor(t, awsAccess(false, time.Now().Add(time.Hour))))
	require.NoError(t, err)
	require.NotEqual(t, demoDiskCloud{}, acc.Cloud)
	require.IsType(t, &awsDiskCloud{}, acc.Cloud)
}
