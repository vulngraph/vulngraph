package assetctx

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// WorkloadGraph is the asset reads a workload's investigation needs.
// asset.Service implements it.
type WorkloadGraph interface {
	BlastRadius(ctx context.Context, seedID string, maxDepth int) (asset.BlastRadius, error)
	BlastRadiusDir(ctx context.Context, seedID string, maxDepth int, dir asset.Direction) (asset.BlastRadius, error)
	List(ctx context.Context, f asset.Filter) ([]asset.Asset, error)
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
	// maxExposureRoutes bounds the ingresses and services checked for an
	// internet path.
	maxExposureRoutes = 10
	// maxImageFindingsShown is how many image findings the bundle lists.
	maxImageFindingsShown = 5
	// maxImagePackages bounds the packages whose findings are read.
	maxImagePackages = 500
	podSearchLimit   = 200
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
// images' packages. A part that cannot be read is reported unknown, never as
// empty, and an unreadable pod list leaves the reach unknown rather than zero.
func (s *Service) addWorkloadBlast(ctx context.Context, out map[string]any, a asset.Asset, maxBR int) string {
	w := s.workloads
	info := map[string]any{}
	out["workload"] = info

	exposure(ctx, w.graph, a, info)

	pods, _, err := w.pods(ctx, a)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload pods unavailable")
		info["pods_known"] = false
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the workload's pods could not be read"
		return "blast radius unavailable"
	}
	info["pods_known"] = true
	ids := make([]string, len(pods))
	for i, p := range pods {
		ids[i] = p.ID
	}
	info["pods"] = ids

	reach, truncated, edges, err := w.reach(ctx, pods, func(ctx context.Context, id string) (asset.BlastRadius, error) {
		return w.graph.BlastRadius(ctx, id, 3)
	})
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload reach unavailable")
		out["blast_radius_known"], out["blast_radius_reason"] = false, "the blast-radius walk failed"
		return "blast radius unavailable"
	}
	part := setBlast(out, reach, truncated, edges, maxBR)
	w.imageFindings(ctx, reach, info)
	return part
}

// exposure records whether an ingress or service that leads to the workload
// has an internet path in the graph.
func exposure(ctx context.Context, g WorkloadGraph, a asset.Asset, info map[string]any) {
	in, err := g.BlastRadiusDir(ctx, a.ID, 3, asset.DirIn)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", a.ID).Msg("assetctx: workload exposure unavailable")
		info["exposure_known"] = false
		return
	}
	info["exposure_known"] = true
	routes := make([]map[string]string, 0)
	checked := 0
	for _, r := range ReachableFrom(in, a.ID) {
		if r.Type != "k8s_ingress" && r.Type != "k8s_service" {
			continue
		}
		if checked++; checked > maxExposureRoutes {
			info["exposure_known"] = false
			return
		}
		hop, err := g.BlastRadiusDir(ctx, r.ID, 1, asset.DirOut)
		if err != nil {
			info["exposure_known"] = false
			return
		}
		if hasInternet(hop) {
			routes = append(routes, map[string]string{"id": r.ID, "type": r.Type, "host": r.Domain})
		}
	}
	info["internet_facing"] = len(routes) > 0
	info["internet_routes"] = routes
}

func hasInternet(br asset.BlastRadius) bool {
	for _, x := range br.Assets {
		if x.Type == "internet" {
			return true
		}
	}
	return false
}

// pods lists the workload's pods: the pods whose owner metadata names it, at
// most maxWorkloadPods of them. capped reports that more pods exist than are
// returned.
func (w *workloadReader) pods(ctx context.Context, a asset.Asset) (pods []asset.Asset, capped bool, err error) {
	list, err := w.graph.List(ctx, asset.Filter{Type: "k8s_pod", Region: a.Region, Search: a.Name, Limit: podSearchLimit})
	if err != nil {
		return nil, false, fmt.Errorf("pods: %w", err)
	}
	if len(list) >= podSearchLimit {
		// The search matches by name, so a full page may have crowded this
		// workload's pods out: an empty result would read as "reaches nothing".
		return nil, false, errors.New("pods: the pod search hit its limit")
	}
	for _, p := range list {
		if id, ok := checks.WorkloadOwnerID(p); ok && id == a.ID {
			pods = append(pods, p)
		}
	}
	sort.Slice(pods, func(i, j int) bool { return pods[i].ID < pods[j].ID })
	if len(pods) > maxWorkloadPods {
		return pods[:maxWorkloadPods], true, nil
	}
	return pods, false, nil
}

// podWalk measures what one pod reaches.
type podWalk func(ctx context.Context, podID string) (asset.BlastRadius, error)

// reach is the union of what each pod can reach (as walk measures it), identity
// and permissions before packages, which are the bulk of an image.
func (w *workloadReader) reach(ctx context.Context, pods []asset.Asset, walk podWalk) (assets []asset.Asset, truncated bool, edges []asset.Edge, err error) {
	seen := map[string]bool{}
	for _, p := range pods {
		seen[p.ID] = true
	}
	for _, p := range pods {
		br, err := walk(ctx, p.ID)
		if errors.Is(err, asset.ErrNotFound) {
			continue // the pod left the inventory between the two reads
		}
		if err != nil {
			return nil, false, nil, fmt.Errorf("reach of %s: %w", p.ID, err)
		}
		truncated = truncated || br.Truncated
		edges = append(edges, br.Edges...)
		for _, x := range ReachableFrom(br, p.ID) {
			if !seen[x.ID] {
				seen[x.ID] = true
				assets = append(assets, x)
			}
		}
	}
	sort.SliceStable(assets, func(i, j int) bool { return assets[i].Type != "package" && assets[j].Type == "package" })
	return assets, truncated, edges, nil
}

// imageFindings summarises the findings on the packages in reach.
func (w *workloadReader) imageFindings(ctx context.Context, reach []asset.Asset, info map[string]any) {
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
	top := make([]map[string]any, 0, maxImageFindingsShown)
	for _, f := range open {
		if len(top) == maxImageFindingsShown {
			break
		}
		top = append(top, map[string]any{
			"title": f.Title, "severity": string(f.Severity), "package": f.ResourceID, "score": f.Score,
			"known_exploited": f.KnownExploited, "must_fix_class": f.MustFixClass, "must_fix_reason": f.MustFixReason,
		})
	}
	info["image_findings_known"] = true
	info["image_findings"] = map[string]any{"total": len(open), "by_severity": bySeverity, "top": top}
}
