package asset

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// GraphReach is the graph engine's internet reach for one asset: Hops is
// GraphReachUnknown, GraphReachNone, or the attacker-movement distance (0 is
// directly exposed), and Reason says, beside GraphReachUnknown, why it was not
// measured ("" when the engine does not know why).
type GraphReach struct {
	Hops   int
	Reason string
}

// The GraphReach.Hops sentinels, the graph engine's own.
const (
	GraphReachUnknown = -2
	GraphReachNone    = -1
)

// ReachReader reads an asset's internet reach from the graph engine. The
// serve process implements it over the worker's graph RPC.
type ReachReader interface {
	InternetReach(ctx context.Context, id string) (GraphReach, error)
}

// Internet reach states (InternetReachResponse.State).
const (
	ReachStateReachable    = "reachable"
	ReachStateNotReachable = "not_reachable"
	ReachStateNotMeasured  = "not_measured"
)

// Why reach was not measured when the engine gave no reason of its own.
const (
	reachWhyReadFailed = "the graph engine could not be read"
	reachWhyNoEngine   = "no graph engine is connected"
	reachWhyUnknown    = "the graph could not decide whether an internet path reaches it"
)

// InternetReachResponse is the graph's internet reach beside exposure_tier,
// which grades only the asset's own entry point: an instance behind a load
// balancer reads exposure none while the graph may reach it, or not know.
// Summary is the one sentence the asset page and get_asset_context both show.
type InternetReachResponse struct {
	State   string `json:"state"`
	Hops    *int   `json:"hops,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Summary string `json:"summary"`
}

// ReadInternetReach is the internet_reach of the single-asset read, shared by
// GET /api/assets/{id} and get_asset_context. No graph engine wired, a failed
// read, and a reach the engine could not measure are all not_measured with
// the reason, never absent and never not_reachable: an absent reach beside
// exposure_tier none read as "Not internet-exposed" alone.
func ReadInternetReach(ctx context.Context, r ReachReader, id string) *InternetReachResponse {
	if r == nil {
		return notMeasuredReach(reachWhyNoEngine)
	}
	reach, err := r.InternetReach(ctx, id)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", id).Msg("internet reach read failed; reported not measured")
		return notMeasuredReach(reachWhyReadFailed)
	}
	switch {
	case reach.Hops == GraphReachNone:
		return &InternetReachResponse{State: ReachStateNotReachable, Summary: "no internet path reaches it in the graph"}
	case reach.Hops >= 0:
		hops := reach.Hops
		summary := "directly reachable from the internet"
		if hops > 0 {
			summary = fmt.Sprintf("reachable from the internet in %d hop(s) through the graph", hops)
		}
		return &InternetReachResponse{State: ReachStateReachable, Hops: &hops, Summary: summary}
	}
	why := reach.Reason
	if why == "" {
		why = reachWhyUnknown
	}
	return notMeasuredReach(why)
}

func notMeasuredReach(why string) *InternetReachResponse {
	return &InternetReachResponse{State: ReachStateNotMeasured, Reason: why, Summary: "internet reach not measured: " + why}
}
