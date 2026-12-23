package assetctx

import (
	"context"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const edgeExposedToInternet = "exposed_to_internet"

// Internet exposure of a workload, as the bundle states it.
const (
	exposureConfirmed = asset.PublicAccessConfirmed
	exposurePossible  = asset.PublicAccessPossible
	exposureNone      = "none"
)

// routeEvidenceKeys are the edge properties copied onto a route: which service
// or pod the correlator derived the exposure through.
var routeEvidenceKeys = []string{"via", "service", "via_pod"}

// exposure records how the workload is exposed to the internet. A public
// LoadBalancer Service puts the exposed_to_internet edge on the workload and
// its pods, an ingress carries its own, so it reads the edges of the workload,
// its walked pods and the ingresses and services leading to it. Each route
// carries its public_access tier: possible is never stated as confirmed.
// exposure_known is false when any read failed or was cut short (the walk hit
// its node budget, more pods than are walked, more routes than are checked);
// internet_exposure is then the strongest route found, never "none". A walk
// that found no route says "none" only when the asset's own exposure tier is
// none, and is otherwise unknown.
func exposure(ctx context.Context, g WorkloadGraph, a asset.Asset, pods []asset.Asset, podsComplete bool, info map[string]any) {
	complete := podsComplete
	var routes []map[string]string

	direct := func(src asset.Asset) {
		hop, err := g.BlastRadiusDir(ctx, src.ID, 1, asset.DirOut)
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Str("asset_id", src.ID).Msg("assetctx: workload exposure unavailable")
			complete = false
			return
		}
		complete = complete && !hop.Truncated
		routes = append(routes, internetRoutes(hop, src)...)
	}
	direct(a)
	for _, p := range pods {
		direct(p)
	}

	in, err := g.BlastRadiusDir(ctx, a.ID, 3, asset.DirIn)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload exposure unavailable")
		complete = false
	} else {
		complete = complete && !in.Truncated
		checked := 0
		for _, r := range ReachableFrom(in, a.ID) {
			if r.Type != "k8s_ingress" && r.Type != "k8s_service" {
				continue
			}
			if checked++; checked > maxExposureRoutes {
				complete = false
				break
			}
			direct(r)
		}
	}

	info["exposure_known"] = complete
	info["internet_routes"] = routes
	switch strongest(routes) {
	case exposureConfirmed:
		info["internet_exposure"] = exposureConfirmed
	case exposurePossible:
		info["internet_exposure"] = exposurePossible
	default:
		// No route in the walk is not "none" until a completed sweep covered the
		// workload: an asset the exposure rules never evaluated has no edge too.
		if !complete {
			break
		}
		tier, err := g.ExposureTier(ctx, a)
		switch {
		case err != nil:
			log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload exposure tier unavailable")
			info["exposure_known"] = false
		case tier == exposureNone:
			info["internet_exposure"] = exposureNone
		case tier == exposureConfirmed || tier == exposurePossible:
			info["internet_exposure"] = tier
		default:
			info["exposure_known"] = false
		}
	}
}

// internetRoutes are the exposed_to_internet edges leaving src in hop, graded.
// An edge observed as "none" is not a route.
func internetRoutes(hop asset.BlastRadius, src asset.Asset) []map[string]string {
	var out []map[string]string
	for _, e := range hop.Edges {
		if e.EdgeType != edgeExposedToInternet || e.SrcID != src.ID {
			continue
		}
		tier := asset.ExposureEdgeTier(e.Properties)
		if tier == asset.PublicAccessNone {
			continue
		}
		route := map[string]string{"id": src.ID, "type": src.Type, "public_access": tier}
		if src.Domain != "" {
			route["host"] = src.Domain
		}
		for _, k := range routeEvidenceKeys {
			if v := e.Properties[k]; v != "" {
				route[k] = v
			}
		}
		out = append(out, route)
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["id"] < out[j]["id"] })
	return out
}

// strongest is the highest tier among routes, or "" for none.
func strongest(routes []map[string]string) string {
	best := ""
	for _, r := range routes {
		switch r["public_access"] {
		case exposureConfirmed:
			return exposureConfirmed
		default:
			best = exposurePossible
		}
	}
	return best
}

// exposureClause is the summary words for the exposure just recorded.
func exposureClause(info map[string]any) string {
	switch info["internet_exposure"] {
	case exposureConfirmed:
		return "internet exposure confirmed"
	case exposurePossible:
		return "internet exposure possible, not confirmed"
	case exposureNone:
		return "no internet route found"
	}
	return "internet exposure not measured"
}
