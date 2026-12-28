package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

// The stored-verdict lookup returns only EC2 instances' gaps: another row,
// or an instance with none stored, is absent, and a failed read is an error,
// never an empty map read as "nothing stored".
func TestPriorInventoryGaps(t *testing.T) {
	var asked []string
	rows := func(_ context.Context, ids []string) ([]asset.Asset, error) {
		asked = ids
		return []asset.Asset{
			{ID: "i-nodata", Type: "ec2_instance", Metadata: map[string]string{asset.MetaPackageInventoryGap: "no_inventory_data"}},
			{ID: "i-pkgs", Type: "ec2_instance", Metadata: map[string]string{asset.MetaPackageInventory: "ssm"}},
			{ID: "vm-1", Type: "gce_instance", Metadata: map[string]string{asset.MetaPackageInventoryGap: "no_inventory_data"}},
		}, nil
	}
	got, err := priorInventoryGaps(rows)(context.Background(), []string{"i-nodata", "i-pkgs", "vm-1", "i-new"})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"i-nodata": "no_inventory_data"}, got)
	require.Equal(t, []string{"i-nodata", "i-pkgs", "vm-1", "i-new"}, asked)

	failing := func(context.Context, []string) ([]asset.Asset, error) { return nil, errors.New("clickhouse down") }
	_, err = priorInventoryGaps(failing)(context.Background(), []string{"i-1"})
	require.Error(t, err)
}

// The worker's registry holds the AWS collector the lookup is wired onto; a
// registry without one is refused at start-up, never left unwired.
func TestWirePriorInventoryGaps(t *testing.T) {
	none := func(context.Context, []string) ([]asset.Asset, error) { return nil, nil }
	require.NoError(t, wirePriorInventoryGaps(newCollectRegistry(jobs.Feeds{}), none))
	require.Error(t, wirePriorInventoryGaps(collect.NewRegistry(), none))
}
