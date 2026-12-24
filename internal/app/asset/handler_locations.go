package asset

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// LocationsResponse is the wire shape of GET /api/assets/{id}/locations, shared
// with the MCP get_asset_context tool. image_count, running_image_count and
// accounts describe the returned images; truncated says the list is a prefix.
type LocationsResponse struct {
	AssetID           string   `json:"asset_id"`
	ImageCount        int      `json:"image_count"`
	RunningImageCount int      `json:"running_image_count"`
	Accounts          []string `json:"accounts"`
	Truncated         bool     `json:"truncated"`
	RunningTruncated  bool     `json:"running_truncated"`
	// RunningGap says why an image with no workload has running_known false
	// beyond running_truncated: container runtimes without a workload
	// inventory, or an unreadable inventory.
	RunningGap       string `json:"running_gap,omitempty"`
	OtherRunnerCount int    `json:"other_runner_count"`
	// OtherRunnersKnown false means the count was not read (an account-limited
	// caller); OtherRunnersAtLeast means it stopped at its cap.
	OtherRunnersKnown   bool            `json:"other_runners_known"`
	OtherRunnersAtLeast bool            `json:"other_runners_at_least"`
	OwnersReason        string          `json:"owners_reason,omitempty"`
	Images              []locationImage `json:"images"`
}

type locationImage struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag,omitempty"`
	Digest     string `json:"digest"`
	AccountID  string `json:"account_id,omitempty"`
	Region     string `json:"region,omitempty"`
	Provider   string `json:"provider,omitempty"`
	// InRegistryKnown false means no registry listing returned the image: the
	// registry state is unknown, and in_registry false is not a measurement.
	InRegistry      bool   `json:"in_registry"`
	InRegistryKnown bool   `json:"in_registry_known"`
	InRegistryAsOf  string `json:"in_registry_as_of,omitempty"`
	PushedAt        string `json:"pushed_at,omitempty"`
	// RunningKnown false means the image has no workload and that is not a
	// measurement: the workload read was cut short, or a container runtime has
	// no workload inventory (running_gap says which).
	RunningCount int                   `json:"running_count"`
	RunningKnown bool                  `json:"running_known"`
	Running      []runningWorkloadResp `json:"running"`
	// OwnerKnown false means no evidence links a repository to the image; it
	// does not mean the image has no owner. OwnerReason then says which
	// lineage evidence was looked for and what of it was not read.
	OwnerKnown  bool                 `json:"owner_known"`
	Owners      []imageOwnerResponse `json:"owners"`
	OwnerReason string               `json:"owner_reason,omitempty"`
}

type runningWorkloadResp struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Name      string `json:"name"`
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	AccountID string `json:"account_id,omitempty"`
}

type imageOwnerResponse struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Provenance    string `json:"provenance"`
	Confidence    string `json:"confidence,omitempty"`
	Tag           string `json:"tag,omitempty"`
	SearchedRepos string `json:"searched_repos,omitempty"`
	Commit        string `json:"commit,omitempty"`
	OCISource     string `json:"oci_source,omitempty"`
}

// ToLocationsResponse shapes Locations for the wire.
func ToLocationsResponse(l Locations) LocationsResponse {
	resp := LocationsResponse{
		AssetID: l.AssetID, ImageCount: len(l.Images), RunningImageCount: l.RunningImageCount(),
		Accounts: append([]string{}, l.AccountIDs()...), Truncated: l.Truncated, RunningTruncated: l.RunningTruncated, RunningGap: l.RunningGap,
		OtherRunnerCount: l.OtherRunners, OtherRunnersKnown: l.OtherRunnersKnown, OtherRunnersAtLeast: l.OtherRunnersAtLeast,
		Images: make([]locationImage, 0, len(l.Images)),
	}
	if l.OwnersWithheld {
		resp.OwnersReason = "not shown to an account-limited credential: repositories belong to no account"
	}
	for _, im := range l.Images {
		out := locationImage{
			ID: im.ID, Repository: im.Repository, Tag: im.Tag, Digest: im.Digest,
			AccountID: im.AccountID, Region: im.Region, Provider: string(im.Provider),
			InRegistry: im.InRegistry, InRegistryKnown: im.InRegistryKnown, InRegistryAsOf: im.InRegistryAsOf, PushedAt: im.PushedAt,
			RunningCount: im.RunningCount, RunningKnown: im.RunningKnown,
			Running:    make([]runningWorkloadResp, 0, len(im.Running)),
			OwnerKnown: len(im.Owners) > 0, Owners: make([]imageOwnerResponse, 0, len(im.Owners)),
			OwnerReason: im.OwnerReason,
		}
		for _, w := range im.Running {
			out.Running = append(out.Running, runningWorkloadResp(w))
		}
		for _, o := range im.Owners {
			out.Owners = append(out.Owners, imageOwnerResponse(o))
		}
		resp.Images = append(resp.Images, out)
	}
	return resp
}

// Locations returns where an asset is installed. Route:
// GET /api/assets/{id}/locations?limit=N. A read that fails is a 503, never an
// empty list: "not installed anywhere" and "could not tell" must not look alike.
func (h *Handler) Locations(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	filter := LocationsFilter{}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			errs.WriteHTTPError(w, errs.InvalidInput("limit must be a positive integer"))
			return
		}
		filter.Limit = n
	}
	if scope, ok := estatescope.From(r.Context()); ok {
		filter.AccountIn = scope.Accounts()
	}
	loc, err := h.svc.Locations(r.Context(), id, filter)
	switch {
	case errors.Is(err, ErrNotFound):
		errs.WriteHTTPError(w, errs.NotFound("asset not found"))
		return
	case errors.Is(err, ErrNoLocations):
		errs.WriteHTTPError(w, errs.InvalidInput("locations are defined for packages and container images only"))
		return
	case err != nil:
		log.FromContext(r.Context()).Error().Err(err).Str("asset_id", id).Msg("asset locations failed")
		errs.WriteHTTPError(w, errs.Unavailable("where this asset is installed could not be read"))
		return
	}
	writeJSON(r.Context(), w, http.StatusOK, ToLocationsResponse(loc))
}
