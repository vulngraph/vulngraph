package mcp

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const locationsDescription = "For a package or container image, locations says where it is installed: the container images " +
	"that ship it (repository, tag, digest, account, region, in_registry, pushed_at; in_registry_known false means no " +
	"registry listing returned the image in the last 72 hours, so in_registry false is unknown; in_registry_as_of, when " +
	"present, is when the earlier listing a carried verdict rests on read the image), the workloads running each image " +
	"(running_count; running lists the first few) and the repositories linked to it (owners, with provenance and confidence). " +
	"known false means NOT READ, never 'not installed'. owner_known false means no evidence links a repository, NOT that the " +
	"image has no owner; owner_reason says which lineage evidence was looked for and what of it was not read. " +
	"Provenance build_push is a repository workflow that pushes the image, compose_build a compose file that builds it, tag_commit an image tag that is a commit of the repository, oci_revision the commit the image's own OCI revision annotation names, found in the annotated repository; image_ref (a file that only names the image) is no longer drawn, as a mention is not lineage. " +
	"running_known false means the workload read was cut short for that image. The image list holds at most " +
	"10 images, each listing at most 3 running workloads (running_count counts them all); truncated true means the image list is a prefix, so counts are lower bounds. other_runner_count counts every runner that is not a container image (VMs and any other kind), a lower bound when other_runners_at_least. " +
	"For an account-limited credential, truncated and running_truncated can reflect images or workloads in other accounts (one bit, no ids). An account-limited credential gets only its accounts' images, no owners (owners_reason says so) and no other_runner_count (other_runners_known false). " +
	"installed_in is the Assets list row's summary: images, hosts and repos it is in, running yes/no/unknown with running_why, " +
	"and the top locations; known false means not read (an account-limited credential is not shown it)."

// LocationsReader reads where a package or container image is installed.
type LocationsReader interface {
	Locations(ctx context.Context, id string, f asset.LocationsFilter) (asset.Locations, error)
}

// WithLocations sets the source of the locations block on get_asset_context.
// Without it the block says it was not read.
func (h *Handler) WithLocations(r LocationsReader) *Handler { h.locations = r; return h }

// locationsView is the locations block: the wire shape of the REST endpoint
// plus a known flag, so a failed read is never a list with no images.
type locationsView struct {
	Known  bool   `json:"known"`
	Reason string `json:"reason,omitempty"`
	*asset.LocationsResponse
}

// addLocations puts the locations block on a get_asset_context response for a
// package or container image. An account-limited caller sees only the images
// of its accounts.
func (h *Handler) addLocations(ctx context.Context, out map[string]any, a asset.Asset) {
	if a.Type != "package" && a.Type != "container_image" {
		return
	}
	if h.locations == nil {
		out["locations"] = locationsView{Reason: "install locations are not wired"}
		return
	}
	loc, err := h.locations.Locations(ctx, a.ID, asset.LocationsFilter{Limit: maxContextLocationImages, AccountIn: scopeAccounts(ctx)})
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("mcp: get_asset_context locations unavailable")
		out["locations"] = locationsView{Reason: "where this asset is installed could not be read"}
		return
	}
	resp := asset.ToLocationsResponse(loc)
	for i := range resp.Images {
		resp.Images[i].Running = resp.Images[i].Running[:min(len(resp.Images[i].Running), maxContextRunningShown)]
	}
	out["locations"] = locationsView{Known: true, LocationsResponse: &resp}
}
