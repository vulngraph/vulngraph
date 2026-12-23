package asset

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
)

// DeployState says whether a package or image runs on anything. It is
// tri-state because "no workload edge" is two different facts: nothing runs it,
// or nothing was reading the place it runs.
type DeployState string

const (
	// DeployDeployed: a fresh runs_image workload edge, a VM inventory or a
	// repository deployment link shows something running it.
	DeployDeployed DeployState = "deployed"
	// DeployAbsent: no workload runs it AND every container runtime in the
	// estate has a workload inventory source. Only this state licenses "not
	// deployed".
	DeployAbsent DeployState = "absent"
	// DeployUnknown: no workload was found, but the answer could be hiding in a
	// runtime nothing inventories, or the walk was cut short or never ran.
	DeployUnknown DeployState = "unknown"
)

// Fan-out caps of the runtime lineage walk. The scorer and the respond context
// share them, so a walk one of them calls complete the other cannot call cut
// short.
const (
	MaxLineageImages    = 200
	MaxLineageWorkloads = 200
	MaxLineageVMs       = 200
)

// DeployEvidence is what one lineage walk established about a package or image.
type DeployEvidence struct {
	// Lineage: the package is linked to anything at all (a repo, an image, a VM).
	Lineage bool
	// ImageLineage: it is linked to a container image, the lineage whose
	// runtimes WorkloadInventory covers.
	ImageLineage bool
	// Running: some fresh edge shows a workload, VM or deployment running it.
	Running bool
	// Truncated: a fan-out cap cut a walk short, so a missing workload may be
	// among the unvisited.
	Truncated bool
}

// ClassifyDeploy is the one place the deploy state is decided; the scorer and
// the respond context both call it, so they cannot disagree.
func ClassifyDeploy(ev DeployEvidence, inv WorkloadInventory) DeployState {
	switch {
	case ev.Running:
		return DeployDeployed
	case !ev.ImageLineage || ev.Truncated || !inv.Complete():
		return DeployUnknown
	}
	return DeployAbsent
}

// Runtime asset types. A managed Kubernetes cluster runs pods the AWS/GCP/OCI
// collector cannot see: only a Kubernetes connector inventories them. ECS and
// Cloud Run are inventoried by their own cloud collectors.
var (
	managedClusterTypes  = []string{"eks_cluster", "gke_cluster", "oci_oke_cluster"}
	inventorySourceTypes = []string{"ecs_cluster", "k8s_cluster", "cloudrun_service"}
)

const (
	// inventoryFreshness is how long a cluster or an inventory source may go
	// unseen before it is treated as gone. Sync never deletes asset rows, so a
	// deleted cluster would otherwise block "absent" forever, and a dead
	// connector would otherwise keep vouching for an inventory it no longer reads.
	inventoryFreshness = 7 * 24 * time.Hour
	// inventoryCacheTTL bounds how often scoring re-reads the cluster lists.
	inventoryCacheTTL = 5 * time.Minute
	// inventoryTypeLimit bounds each by-type read.
	inventoryTypeLimit = 2000
)

// UnreadCluster is a managed Kubernetes cluster with no workload inventory.
type UnreadCluster struct {
	ID, Name, Type, AccountID, Region string
}

// WorkloadInventory is the estate's workload-inventory coverage. An image is
// digest-addressed and pullable from any account, so coverage is estate-wide:
// one uninventoried cluster anywhere keeps "no workload found" at unknown.
type WorkloadInventory struct {
	// Sources counts fresh inventory sources: ECS clusters, Kubernetes
	// clusters connected to a Kubernetes connector, Cloud Run services.
	Sources int
	// Unread lists fresh managed Kubernetes clusters no Kubernetes connector
	// reads.
	Unread []UnreadCluster
}

// Complete reports whether an absent workload edge is an observation: at least
// one inventory source exists, and no detected runtime lacks one. With no
// source at all nothing was observing anything.
func (w WorkloadInventory) Complete() bool { return w.Sources > 0 && len(w.Unread) == 0 }

// Gap is the operator-readable coverage statement, empty when Complete.
func (w WorkloadInventory) Gap() string {
	switch {
	case len(w.Unread) > 0:
		return fmt.Sprintf("%d managed Kubernetes %s no workload inventory (no Kubernetes connector reads %s)",
			len(w.Unread), pluralVerb(len(w.Unread), "cluster has", "clusters have"), pluralVerb(len(w.Unread), "it", "them"))
	case w.Sources == 0:
		return "no workload inventory source exists (no ECS, Kubernetes or Cloud Run inventory)"
	}
	return ""
}

func pluralVerb(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// BuildWorkloadInventory derives the coverage from the cluster and inventory
// assets by type. Pure, so the matrix of cases is table-testable.
func BuildWorkloadInventory(byType map[string][]Asset, now time.Time) WorkloadInventory {
	fresh := func(a Asset) bool { return a.LastSeen.After(now.Add(-inventoryFreshness)) }

	var inv WorkloadInventory
	issuers := map[string]bool{}
	clusterIDs := map[string]bool{}
	for _, t := range inventorySourceTypes {
		for _, a := range byType[t] {
			if !fresh(a) {
				continue
			}
			inv.Sources++
			if t == "k8s_cluster" {
				if iss := normalizeIssuer(a.Metadata["oidc_issuer"]); iss != "" {
					issuers[iss] = true
				}
				if id := a.Metadata["cloud_cluster_id"]; id != "" {
					clusterIDs[id] = true
				}
			}
		}
	}
	for _, t := range managedClusterTypes {
		for _, c := range byType[t] {
			if !fresh(c) {
				continue
			}
			if iss := normalizeIssuer(c.Metadata["oidc_issuer"]); (iss != "" && issuers[iss]) || clusterIDs[c.ID] {
				continue
			}
			inv.Unread = append(inv.Unread, UnreadCluster{ID: c.ID, Name: c.Name, Type: c.Type, AccountID: c.AccountID, Region: c.Region})
		}
	}
	return inv
}

// normalizeIssuer compares an EKS cluster's OIDC issuer URL with the one a
// Kubernetes connector discovered, whatever scheme, case or trailing slash.
func normalizeIssuer(issuer string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(issuer), "https://"), "/")
}

// inventoryCache memoizes the last WorkloadInventory read.
type inventoryCache struct {
	mu   sync.Mutex
	at   time.Time
	last WorkloadInventory
}

// WorkloadInventory reads the estate's workload-inventory coverage. A failed
// read is an error, never an empty inventory: callers must not read it as
// "nothing runs anywhere".
func (s *Service) WorkloadInventory(ctx context.Context) (WorkloadInventory, error) {
	s.inventory.mu.Lock()
	defer s.inventory.mu.Unlock()
	now := s.now()
	if !s.inventory.at.IsZero() && now.Sub(s.inventory.at) < inventoryCacheTTL {
		return s.inventory.last, nil
	}
	byType := map[string][]Asset{}
	for _, group := range [][]string{managedClusterTypes, inventorySourceTypes} {
		for _, t := range group {
			assets, err := s.repo.ListByType(ctx, t, inventoryTypeLimit)
			if err != nil {
				return WorkloadInventory{}, fmt.Errorf("WorkloadInventory: %w", err)
			}
			byType[t] = assets
		}
	}
	s.inventory.last = BuildWorkloadInventory(byType, now)
	s.inventory.at = now
	return s.inventory.last, nil
}

// ImageRunners is the workloads a set of images runs on, from fresh runs_image
// edges. Shared by the scorer and the respond context.
type ImageRunners struct {
	// Workloads are the distinct running workloads (id and type).
	Workloads []Edge
	// Truncated: an image or workload cap cut the walk short.
	Truncated bool
}

// SourceReader is the bounded endpoint read ImageRunnersOf needs.
type SourceReader interface {
	LineageSources(ctx context.Context, ids []string, edgeType string, limit int) ([]Edge, bool, error)
}

// ImageRunnersOf walks container_image ← runs_image ← workload for at most
// maxImages images and maxWorkloads workloads in one batched read. A missing
// workload on a truncated walk is a sample, never absence.
func ImageRunnersOf(ctx context.Context, r SourceReader, imageIDs []string, maxImages, maxWorkloads int) (ImageRunners, error) {
	out := ImageRunners{Truncated: len(imageIDs) > maxImages}
	if out.Truncated {
		imageIDs = imageIDs[:maxImages]
	}
	edges, truncated, err := r.LineageSources(ctx, imageIDs, "runs_image", maxWorkloads)
	if err != nil {
		return ImageRunners{}, fmt.Errorf("ImageRunnersOf: %w", err)
	}
	out.Truncated = out.Truncated || truncated
	seen := map[string]bool{}
	for _, e := range edges {
		if e.SrcID == "" || seen[e.SrcID] {
			continue
		}
		seen[e.SrcID] = true
		out.Workloads = append(out.Workloads, Edge{SrcID: e.SrcID, SrcType: e.SrcType})
	}
	return out, nil
}
