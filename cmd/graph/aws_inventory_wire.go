package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
)

// wirePriorInventoryGaps makes an EC2 instance this process has not read keep
// a stored no_inventory_data verdict rather than flip it to
// inventory_pending: the SSM inventory cache is per process, and a sync may
// run on any of them (collectaws.SetPriorInventoryGaps).
func wirePriorInventoryGaps(registry *collect.Registry, byIDs func(context.Context, []string) ([]asset.Asset, error)) error {
	awsAny, err := registry.For(connector.TypeAWS)
	if err != nil {
		return fmt.Errorf("wirePriorInventoryGaps: %w", err)
	}
	awsCollector, ok := awsAny.(*collectaws.Collector)
	if !ok {
		return fmt.Errorf("wirePriorInventoryGaps: registered AWS collector is %T, not *aws.Collector", awsAny)
	}
	awsCollector.SetPriorInventoryGaps(priorInventoryGaps(byIDs))
	return nil
}

// priorInventoryGaps reads the stored package_inventory_gap of EC2 instances
// by id; any other row, or one with no gap stored, is absent.
func priorInventoryGaps(byIDs func(context.Context, []string) ([]asset.Asset, error)) collectaws.PriorInventoryGaps {
	return func(ctx context.Context, ids []string) (map[string]string, error) {
		assets, err := byIDs(ctx, ids)
		if err != nil {
			return nil, fmt.Errorf("prior inventory gaps: %w", err)
		}
		out := make(map[string]string, len(assets))
		for _, a := range assets {
			if gap := a.Metadata[asset.MetaPackageInventoryGap]; a.Type == "ec2_instance" && gap != "" {
				out[a.ID] = gap
			}
		}
		return out, nil
	}
}
