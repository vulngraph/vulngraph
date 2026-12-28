package assetctx

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// WorkloadGraph is the asset reads a workload's investigation needs.
// asset.Service implements it.
type WorkloadGraph interface {
	BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
	BlastRadiusDir(ctx context.Context, seedID string, maxDepth int, dir asset.Direction) (asset.BlastRadius, error)
	List(ctx context.Context, f asset.Filter) ([]asset.Asset, error)
	// ExposureTier is the asset's graded exposure; none only when a completed
	// sweep covered the asset.
	ExposureTier(ctx context.Context, a asset.Asset) (string, error)
}

// ResourceFindings reads the findings on a set of resources. finding.Service
// implements it.
type ResourceFindings interface {
	ByResourceIDs(ctx context.Context, ids []string) ([]finding.Finding, error)
}

type workloadReader struct {
	graph    WorkloadGraph
	findings ResourceFindings
}

const (
	// maxWorkloadPods bounds the pods whose reach is walked.
	maxWorkloadPods = 5
	// maxExposureRoutes bounds the ingresses and services leading to the
	// workload that are checked for an internet path.
	maxExposureRoutes = 10
	// maxImageFindingsShown is how many image findings the bundle lists.
	maxImageFindingsShown = 5
	// maxImagePackages bounds the packages whose findings are read.
	maxImagePackages = 500
)

// workloadTypes are the Kubernetes owners whose pods carry the reach. The
// workload row itself has no outgoing edges.
var workloadTypes = map[string]bool{
	"k8s_deployment": true, "k8s_statefulset": true, "k8s_daemonset": true, "k8s_job": true,
}

func isWorkload(a asset.Asset) bool { return workloadTypes[a.Type] }

// addWorkloadBlast investigates a workload through the things the graph holds
// about it: the paths from the internet to it, what its pods can reach (their
// service account's permissions, their images) and the findings on those
// images' packages. A part that cannot be read, or was read only in part, is
// reported unknown or as a lower bound, never as empty: an unreadable pod list
// leaves the reach unknown, and pods cut by the walk cap make it a lower bound.
func (s *Service) addWorkloadBlast(ctx context.Context, out map[string]any, a asset.Asset, maxBR int) string {
	w := s.workloads
	info := map[string]any{}
	out["workload"] = info

	pods, total, err := w.pods(ctx, a)
	podsCut := err == nil && total > len(pods)
	exposure(ctx, w.graph, a, pods, err == nil && !podsCut, info)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload pods unavailable")
		info["pods_known"] = false
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the workload's pods could not be read"
		return "blast radius unavailable, " + exposureClause(info)
	}
	info["pods_known"] = true
	ids := make([]string, len(pods))
	for i, p := range pods {
		ids[i] = p.ID
	}
	info["pods"], info["pods_total"], info["pods_truncated"] = ids, total, podsCut
	if len(pods) == 0 {
		out["blast_radius_known"], out["blast_radius_reason"] = false, noPodsWhy
		return "blast radius unmeasured (" + noPodsWhy + "), " + exposureClause(info)
	}

	reach, truncated, edges, podFloor, err := w.reach(ctx, pods, func(ctx context.Context, id string) (asset.BlastRadius, error) {
		return w.graph.BlastRadius(ctx, id, graphschema.BlastDepthBySeed)
	})
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload reach unavailable")
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the blast-radius walk failed"
		return "blast radius unavailable, " + exposureClause(info)
	}
	partial := truncated || podsCut
	floor := graphschema.BlastLowerBoundJoin(asset.BlastLowerBoundOfWalk(reach, edges), podFloor)
	part := s.setBlast(ctx, out, reach, partial, floor, edges, ids, maxBR)
	s.imageFindings(ctx, reach, partial, info)
	return part + ", " + exposureClause(info)
}

// errNoPodWalked is the reach of a workload whose pods were all gone by the
// time they were walked: unknown, not empty.
var errNoPodWalked = errors.New("none of the workload's pods could be walked")

// podWalk measures what one pod reaches.
type podWalk func(ctx context.Context, podID string) (asset.BlastRadius, error)

// reach is the union of what each pod can reach (as walk measures it), identity
// and permissions before packages, which are the bulk of an image. floor
// joins the pods' own lower-bound reasons (a pod running as a role the
// inventory does not hold), which the union's assets alone cannot show; the
// pods' walks share one read of their declared identities.
func (w *workloadReader) reach(ctx context.Context, pods []asset.Asset, walk podWalk) (assets []asset.Asset, truncated bool, edges []asset.Edge, floor string, err error) {
	ctx = asset.WithExecRoleMemo(ctx)
	var floors []string
	seen := map[string]bool{}
	for _, p := range pods {
		seen[p.ID] = true
	}
	walked := 0
	for _, p := range pods {
		br, err := walk(ctx, p.ID)
		if errors.Is(err, asset.ErrNotFound) {
			continue // the pod left the inventory between the two reads
		}
		if err != nil {
			return nil, false, nil, "", fmt.Errorf("reach of %s: %w", p.ID, err)
		}
		walked++
		truncated = truncated || br.Truncated
		floors = append(floors, br.LowerBound)
		edges = append(edges, br.Edges...)
		for _, x := range ReachableFrom(br, p.ID) {
			if !seen[x.ID] {
				seen[x.ID] = true
				assets = append(assets, x)
			}
		}
	}
	if len(pods) > 0 && walked == 0 {
		return nil, false, nil, "", errNoPodWalked
	}
	sort.SliceStable(assets, func(i, j int) bool { return assets[i].Type != "package" && assets[j].Type == "package" })
	return assets, truncated, edges, graphschema.BlastLowerBoundJoin(floors...), nil
}

// imageFindings summarises the findings on the packages in reach. partial
// says the reach itself was cut short, so the packages and their findings are a
// lower bound: image_findings_count_at_least is then set and the total is never
// a complete one. Each shown finding carries its suppression standing; total
// counts open findings, suppressed or not.
func (s *Service) imageFindings(ctx context.Context, reach []asset.Asset, partial bool, info map[string]any) {
	w := s.workloads
	var ids []string
	for _, x := range reach {
		if x.Type == "package" {
			ids = append(ids, x.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	if w.findings == nil || len(ids) > maxImagePackages {
		info["image_findings_known"] = false
		return
	}
	fs, err := w.findings.ByResourceIDs(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("assetctx: image findings unavailable")
		info["image_findings_known"] = false
		return
	}
	open := fs[:0]
	for _, f := range fs {
		if f.ResolvedAt.IsZero() || f.ResolvedAt.Year() <= 1970 {
			open = append(open, f)
		}
	}
	sort.SliceStable(open, func(i, j int) bool { return open[i].Score > open[j].Score })
	bySeverity := map[string]int{}
	for _, f := range open {
		bySeverity[string(f.Severity)]++
	}
	shown := open
	if len(shown) > maxImageFindingsShown {
		shown = shown[:maxImageFindingsShown]
	}
	top := make([]map[string]any, 0, len(shown))
	for _, v := range s.Annotate(ctx, shown) {
		f := v.Finding
		row := map[string]any{
			"title": f.Title, "severity": string(f.Severity), "package": f.ResourceID, "score": f.Score,
			"known_exploited": f.KnownExploited, "must_fix_class": f.MustFixClass, "must_fix_reason": f.MustFixReason,
			"suppression_known": v.SuppressionKnown,
		}
		if v.SuppressionKnown {
			row["is_suppressed"], row["exception_expired"] = *v.IsSuppressed, *v.ExceptionExpired
		}
		top = append(top, row)
	}
	info["image_findings_known"] = true
	if partial {
		info["image_findings_count_at_least"] = true
	}
	info["image_findings"] = map[string]any{"total": len(open), "by_severity": bySeverity, "top": top}
}
