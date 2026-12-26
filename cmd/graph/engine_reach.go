package main

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// engineReach reads one asset's internet reach from the remote graph engine,
// for the asset page and get_asset_context (asset.ReachReader). Unlike
// TryNodeSignals, a call that did not answer is an error, so the read says
// the engine could not be read rather than giving no reason.
type engineReach struct{ engine *remoteEngine }

func (e engineReach) InternetReach(ctx context.Context, id string) (asset.GraphReach, error) {
	// Signals only: the page uses no blast count, and a walk per view would
	// take enrich-context lane time from enrichment.
	resp, err := e.engine.enrichContext(ctx, graphstore.EnrichContextRequest{IDs: []string{id}, SignalsOnly: true})
	if err != nil {
		return asset.GraphReach{Hops: asset.GraphReachUnknown}, fmt.Errorf("InternetReach: %w", err)
	}
	n, ok := resp.Nodes[id]
	if !ok {
		return asset.GraphReach{Hops: asset.GraphReachUnknown}, fmt.Errorf("InternetReach: remote graph engine: no answer for %q", id)
	}
	if n.Signals == nil {
		return asset.GraphReach{Hops: asset.GraphReachUnknown}, fmt.Errorf("InternetReach: remote: %s", n.SignalsError)
	}
	return asset.GraphReach{Hops: n.Signals.InternetHops, Reason: n.Signals.ReachUnknownReason}, nil
}

// serveReachReader is the asset page's internet-reach reader: the worker's
// graph over GRAPH_RPC_URL, or nil when serve names no graph engine.
func serveReachReader(getenv func(string) string) asset.ReachReader {
	url := getenv("GRAPH_RPC_URL")
	if url == "" {
		return nil
	}
	return engineReach{engine: newRemoteEngine(url, getenv("GRAPH_RPC_SECRET"), nil)}
}
