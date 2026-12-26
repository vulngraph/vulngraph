package overview

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Two images pulled by one tag share a display name; their ids (the digests)
// and what changed tell the rows apart, and a moved tag is named as one, not
// as a rename. The field is the drift read's own (asset.DriftFieldImageTag),
// so list_drift_events and this feed name one event alike.
func TestGet_ChangeEventsCarryTheIDAndWhatChanged(t *testing.T) {
	src, _ := goodSources()
	src.Drift = fakeDrift{events: []asset.DriftEvent{
		{Kind: asset.DriftKindChanged, AssetID: "image/sha256:aaa", AssetName: "registry/app:latest", AssetType: "container_image",
			Field: asset.DriftFieldImageTag, OldValue: "registry/app:v1", NewValue: "registry/app:latest", DetectedAt: t0},
		{Kind: asset.DriftKindChanged, AssetID: "image/sha256:bbb", AssetName: "registry/app:latest", AssetType: "container_image",
			Field: asset.DriftFieldImageTag, OldValue: "registry/app:v2", NewValue: "registry/app:latest", DetectedAt: t0},
		{Kind: asset.DriftKindChanged, AssetID: "i-0002", AssetName: "web-2", AssetType: "ec2_instance",
			Field: "name", OldValue: "web-1", NewValue: "web-2", DetectedAt: t0},
	}}
	now := t0
	ov, err := newTestService(src, &now).Get(context.Background())
	require.NoError(t, err)
	require.Equal(t, []ChangeEvent{
		{Kind: "changed", Asset: "registry/app:latest", AssetID: "image/sha256:aaa", AssetType: "container_image",
			Field: "image_tag", OldValue: "registry/app:v1", NewValue: "registry/app:latest", DetectedAt: t0},
		{Kind: "changed", Asset: "registry/app:latest", AssetID: "image/sha256:bbb", AssetType: "container_image",
			Field: "image_tag", OldValue: "registry/app:v2", NewValue: "registry/app:latest", DetectedAt: t0},
		{Kind: "changed", Asset: "web-2", AssetID: "i-0002", AssetType: "ec2_instance",
			Field: "name", OldValue: "web-1", NewValue: "web-2", DetectedAt: t0},
	}, ov.Changes.Events)
	require.Contains(t, ov.Text(),
		"- changed registry/app:latest (container_image, id image/sha256:bbb) image_tag 2026-12-08T10:00:00Z\n")
}

// A long id or value keeps its end, where an ARN names the resource and an
// image reference its tag.
func TestClipTail_KeepsTheEnd(t *testing.T) {
	arn := "arn:aws:ecs:us-east-1:000000000000:task-definition/a-rather-long-family-name:42"
	require.Equal(t, "..."+arn[len(arn)-maxIDBytes:], clipTail(arn, maxIDBytes))
	require.Equal(t, "short", clipTail(" short\n", maxIDBytes))
}
