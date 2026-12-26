package asset

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Locations reads where a package is installed (the container images with a
// fresh runs_package edge to it) or, for a container image, the image itself,
// each with the workloads running it and the repositories linked to it. Any
// failed read fails the call: a partial answer would read as "not installed",
// "not running" or "no owner".
func (s *Service) Locations(ctx context.Context, id string, f LocationsFilter) (Locations, error) {
	a, err := s.GetInventory(ctx, id)
	if err != nil {
		return Locations{}, fmt.Errorf("Locations: %w", err)
	}
	if len(f.AccountIn) > 0 && a.AccountID != "" && !slices.Contains(f.AccountIn, a.AccountID) {
		return Locations{}, fmt.Errorf("Locations: %w", ErrNotFound)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLocationImages
	}
	limit = min(limit, MaxLocationImages)

	scoped := len(f.AccountIn) > 0
	out := Locations{AssetID: id, OwnersWithheld: scoped}
	var imageIDs []string
	switch a.Type {
	case "container_image":
		imageIDs = []string{id}
	case "package":
		// A scoped caller's images are picked after the read, so read the
		// widest page: the limit applies to what is in scope, and a cut read
		// stays truncated because the unread images may be in scope.
		readLimit := limit
		if scoped {
			readLimit = MaxLocationImages
		}
		var truncated bool
		imageIDs, truncated, err = s.repo.ImagesOfPackage(ctx, id, readLimit)
		if err != nil {
			return Locations{}, fmt.Errorf("Locations: images of %s: %w", id, err)
		}
		out.Truncated = truncated
		if !scoped {
			out.OtherRunners, out.OtherRunnersAtLeast, err = s.repo.OtherRunnersOfPackage(ctx, id, maxOtherRunners)
			if err != nil {
				return Locations{}, fmt.Errorf("Locations: other runners of %s: %w", id, err)
			}
			out.OtherRunnersKnown = true
		}
	default:
		return Locations{}, fmt.Errorf("Locations: %w", ErrNoLocations)
	}
	if len(imageIDs) == 0 {
		return out, nil
	}

	rows, err := s.repo.ByIDs(ctx, imageIDs)
	if err != nil {
		return Locations{}, fmt.Errorf("Locations: hydrate %d images: %w", len(imageIDs), err)
	}
	byID := make(map[string]Asset, len(rows))
	for _, r := range rows {
		byID[r.ID] = r
	}
	for _, imageID := range imageIDs {
		im := installedImage(imageID, byID[imageID], s.now())
		// An image whose row is missing has no account to prove it in scope.
		if len(f.AccountIn) > 0 && !slices.Contains(f.AccountIn, im.AccountID) {
			continue
		}
		out.Images = append(out.Images, im)
	}
	if len(out.Images) > limit {
		out.Images, out.Truncated = out.Images[:limit], true
	}
	if len(out.Images) == 0 {
		return out, nil
	}
	if err := s.attachRunning(ctx, &out, f.AccountIn); err != nil {
		return Locations{}, err
	}
	if !scoped {
		if err := s.attachOwners(ctx, &out); err != nil {
			return Locations{}, err
		}
	}
	sort.SliceStable(out.Images, func(i, j int) bool {
		a, b := out.Images[i], out.Images[j]
		if (a.RunningCount > 0) != (b.RunningCount > 0) {
			return a.RunningCount > 0
		}
		if a.Repository != b.Repository {
			return a.Repository < b.Repository
		}
		return a.ID < b.ID
	})
	return out, nil
}

// installedImage shapes an image row as a location. A registry verdict is
// read only while its listing is fresh (CarriedFactFresh): a listing's own
// row is as of its last_seen, a carried one as of in_registry_as_of. An older
// verdict, or an unparseable listing time, is unknown. The push time is shown
// whatever the verdict's age.
func installedImage(id string, row Asset, now time.Time) InstalledImage {
	asOf := row.Metadata[MetaInRegistryAsOf]
	listedAt := row.LastSeen
	if asOf != "" {
		listedAt, _ = time.Parse(time.RFC3339, asOf)
	}
	listed := row.Metadata[MetaInRegistry] == "true" && CarriedFactFresh(listedAt, now)
	im := InstalledImage{
		ID:              id,
		Digest:          row.Metadata["image_id"],
		AccountID:       row.AccountID,
		Region:          row.Region,
		Provider:        row.Provider,
		InRegistry:      listed,
		InRegistryKnown: listed,
		// A push time does not go stale; only the verdict expires.
		PushedAt: row.Metadata[MetaPushedAt],
	}
	if listed {
		im.InRegistryAsOf = asOf
	}
	// An image id is "image/<digest>", so the digest survives a missing row or
	// a collector that did not record image_id.
	if im.Digest == "" {
		im.Digest = strings.TrimPrefix(id, "image/")
	}
	name := row.Name
	if name == "" {
		name = row.Metadata["image_ref"]
	}
	im.Repository, im.Tag = splitImageName(name)
	return im
}

// attachRunning fills each image's running workloads from its fresh runs_image
// edges, keeping only workloads that are live and, for a scoped caller, in scope.
func (s *Service) attachRunning(ctx context.Context, out *Locations, accountIn []string) error {
	ids := make([]string, len(out.Images))
	for i, im := range out.Images {
		ids[i] = im.ID
	}
	edges, truncated, err := s.repo.RunnersOfImages(ctx, ids, locationRunnerEdges)
	if err != nil {
		return fmt.Errorf("Locations: workloads running %d images: %w", len(ids), err)
	}
	out.RunningTruncated = truncated

	var workloadIDs []string
	for _, e := range edges {
		workloadIDs = append(workloadIDs, e.SrcID)
	}
	workloads, err := s.liveAssets(ctx, workloadIDs)
	if err != nil {
		return fmt.Errorf("Locations: hydrate workloads: %w", err)
	}
	byImage := map[string][]RunningWorkload{}
	unconfirmed := map[string]bool{}
	for _, e := range edges {
		w, ok := workloads[e.SrcID]
		if !ok || (len(accountIn) > 0 && !slices.Contains(accountIn, w.AccountID)) {
			continue
		}
		if unconfirmedRunner(w, e.DstID) {
			// Kept because the set is incomplete, not because it was seen:
			// neither running nor stopped is measured.
			unconfirmed[e.DstID] = true
			continue
		}
		byImage[e.DstID] = append(byImage[e.DstID], RunningWorkload{
			ID: w.ID, Type: w.Type, Name: w.Name, Cluster: workloadCluster(w),
			Namespace: w.Metadata["namespace"], AccountID: w.AccountID,
		})
	}
	inv, gap := s.runningCoverage(ctx, byImage, out.Images, accountIn)
	out.RunningGap = gap
	for i := range out.Images {
		running := byImage[out.Images[i].ID]
		sort.Slice(running, func(a, b int) bool { return running[a].ID < running[b].ID })
		out.Images[i].RunningCount = len(running)
		out.Images[i].RunningKnown = runningKnown(len(running), truncated, inv)
		if len(running) == 0 && unconfirmed[out.Images[i].ID] {
			out.Images[i].RunningKnown = false
			if out.RunningGap == "" {
				out.RunningGap = unconfirmedRunnerGap
			}
		}
		out.Images[i].Running = running[:min(len(running), maxRunningShown)]
	}
	return nil
}

// unconfirmedRunnerGap is the RunningGap of an image whose only runners did
// not resolve every running container's digest (unconfirmedRunner).
const unconfirmedRunnerGap = "a workload linked to this image did not resolve every running container's image digest, so whether it still runs this image is unknown"

// runningKnown is ClassifyDeploy for one image, so "runs on nothing" here and
// repository_lineage's deploy_state agree: zero workloads is a measurement only
// when the workload read was whole and every container runtime has a workload
// inventory.
func runningKnown(running int, truncated bool, inv WorkloadInventory) bool {
	ev := DeployEvidence{Lineage: true, ImageLineage: true, Running: running > 0, Truncated: truncated}
	return ClassifyDeploy(ev, inv) != DeployUnknown
}

// runningCoverage reads the workload inventory only when some image has no
// running workload, the one case it decides. A failed read leaves the
// inventory empty, which is never Complete, so those images stay unknown.
//
// For an unscoped caller the coverage is estate-wide: an image is
// digest-addressed, so a runtime in another account can pull and run it, and
// its being unread keeps "runs on nothing" unknown. An account-limited caller
// is shown only its accounts' workloads, so it is judged, and told, only by
// its accounts' runtimes (WorkloadInventory.In).
func (s *Service) runningCoverage(ctx context.Context, byImage map[string][]RunningWorkload, images []InstalledImage, accountIn []string) (WorkloadInventory, string) {
	needed := false
	for _, im := range images {
		if len(byImage[im.ID]) == 0 {
			needed = true
			break
		}
	}
	if !needed {
		return WorkloadInventory{}, ""
	}
	inv, err := s.WorkloadInventory(ctx)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("Locations: workload inventory unreadable, running state unknown")
		return WorkloadInventory{}, "the workload inventory could not be read"
	}
	inv = inv.In(accountIn)
	return inv, inv.Gap()
}

// workloadCluster names the cluster a workload runs in: an ECS service's
// cluster (the name in its recorded cluster ARN), or a Kubernetes workload's
// cluster, which the Kubernetes collector records as the asset's region. Any
// other workload has no cluster, and its region is never reported as one.
func workloadCluster(w Asset) string {
	if c := w.Metadata["cluster"]; c != "" {
		if _, name, ok := strings.Cut(c, ":cluster/"); ok && name != "" {
			return name
		}
		return c
	}
	if w.Provider == ProviderKubernetes {
		return w.Region
	}
	return ""
}

// attachOwners fills each image's linked repositories from its fresh defined_in
// edges. An image with none stays ownerless-by-evidence, never "unowned".
func (s *Service) attachOwners(ctx context.Context, out *Locations) error {
	ids := make([]string, len(out.Images))
	for i, im := range out.Images {
		ids[i] = im.ID
	}
	edges, err := s.repo.EdgesOutBatch(ctx, ids, EdgeTypeDefinedIn)
	if err != nil {
		return fmt.Errorf("Locations: owners of %d images: %w", len(ids), err)
	}
	var repoIDs []string
	for _, e := range edges {
		if e.DstType == "github_repo" && !IsIdentifierMention(e) {
			repoIDs = append(repoIDs, e.DstID)
		}
	}
	repos, err := s.liveAssets(ctx, repoIDs)
	if err != nil {
		return fmt.Errorf("Locations: hydrate owners: %w", err)
	}
	owners := map[string][]ImageOwner{}
	for _, e := range edges {
		repo, ok := repos[e.DstID]
		if e.DstType != "github_repo" || !ok || IsIdentifierMention(e) {
			continue
		}
		provenance := e.Properties["provenance"]
		if provenance == "" {
			provenance = EdgeTypeDefinedIn
		}
		owners[e.SrcID] = append(owners[e.SrcID], ImageOwner{
			ID: repo.ID, Name: repo.Name, Provenance: provenance, Confidence: e.Properties["confidence"],
			Tag: e.Properties["tag"], SearchedRepos: e.Properties["searched_repos"], Commit: e.Properties["commit"],
			OCISource: e.Properties["oci_source"],
		})
	}
	for i := range out.Images {
		o := owners[out.Images[i].ID]
		sort.Slice(o, func(a, b int) bool { return o[a].ID < o[b].ID })
		out.Images[i].Owners = o
	}
	s.fillOwnerReasons(ctx, out)
	return nil
}

// liveAssets returns the current rows of the ids that are live inventory.
func (s *Service) liveAssets(ctx context.Context, ids []string) (map[string]Asset, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ids = slices.Compact(slices.Sorted(slices.Values(ids)))
	live, err := s.repo.LiveIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("liveness: %w", err)
	}
	rows, err := s.repo.ByIDs(ctx, live)
	if err != nil {
		return nil, fmt.Errorf("rows: %w", err)
	}
	out := make(map[string]Asset, len(rows))
	for _, r := range rows {
		out[r.ID] = r
	}
	return out, nil
}
