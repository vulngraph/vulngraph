package asset

import (
	"context"
	"errors"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// clusterCoverageLimit bounds the cluster read. Hitting it marks the report
// truncated: a cluster past the cap is not listed, never listed as covered.
const clusterCoverageLimit = 5000

// ErrClusterCoverageUnwired: this service has no Kubernetes scope source, so
// no cluster's coverage can be judged.
var ErrClusterCoverageUnwired = errors.New("asset: Kubernetes scope registry not wired")

// WithKubernetesScopes wires the scope registry the cluster coverage rule
// reads. Without it ClusterCoverage returns ErrClusterCoverageUnwired.
func (s *Service) WithKubernetesScopes(src KubernetesScopeSource) *Service {
	s.k8sScopes = src
	return s
}

// ClusterCoverage derives every managed cluster's Kubernetes coverage. A
// failed read is an error, never a report that reads as covered. Clusters
// with a deletion proof no later sighting contradicts are left out.
func (s *Service) ClusterCoverage(ctx context.Context) (ClusterCoverageReport, error) {
	if s.k8sScopes == nil {
		return ClusterCoverageReport{}, ErrClusterCoverageUnwired
	}
	assets, truncated, err := s.repo.ListClusterCoverageAssets(ctx, clusterCoverageLimit)
	if err != nil {
		return ClusterCoverageReport{}, fmt.Errorf("ClusterCoverage: %w", err)
	}
	scopes, err := s.k8sScopes(ctx)
	if err != nil {
		return ClusterCoverageReport{}, fmt.Errorf("ClusterCoverage: scopes: %w", err)
	}
	now := s.now()
	var clusters, k8s, stale []Asset
	for _, a := range assets {
		switch {
		case a.Type == k8sType:
			k8s = append(k8s, a)
		case IsManagedClusterType(a.Type):
			clusters = append(clusters, a)
			if !a.LastSeen.After(now.Add(-graphschema.EdgeFreshnessWindow)) {
				stale = append(stale, a)
			}
		}
	}
	if len(stale) > 0 {
		deleted, err := s.VerifyDeletedAssets(ctx, idsOf(stale))
		if err != nil {
			return ClusterCoverageReport{}, fmt.Errorf("ClusterCoverage: deletion proofs: %w", err)
		}
		live := clusters[:0]
		for _, c := range clusters {
			if !deleted[c.ID] {
				live = append(live, c)
			}
		}
		clusters = live
	}
	return ClusterCoverageReport{Clusters: DeriveClusterCoverage(clusters, k8s, scopes, now), Truncated: truncated}, nil
}

// ClusterCoverageOf is one managed cluster's coverage; ok is false when the
// asset is not a managed cluster the report lists.
func (s *Service) ClusterCoverageOf(ctx context.Context, id string) (ClusterCoverage, bool, error) {
	r, err := s.ClusterCoverage(ctx)
	if err != nil {
		return ClusterCoverage{}, false, fmt.Errorf("ClusterCoverageOf: %w", err)
	}
	c, ok := r.Of(id)
	return c, ok, nil
}

// clusterBlastUnwalkable is the unwalkable error of a managed cluster seed,
// extended with whether its workloads were read: an uncovered cluster says
// they were not, and a failed coverage read says that is unknown. Any other
// error, or a service with no scope source, is returned unchanged.
func (s *Service) clusterBlastUnwalkable(ctx context.Context, seed Asset, err error) error {
	var ue *BlastUnwalkableError
	if !IsManagedClusterType(seed.Type) || s.k8sScopes == nil || !errors.As(err, &ue) {
		return err
	}
	cov, ok, cerr := s.ClusterCoverageOf(ctx, seed.ID)
	switch {
	case cerr != nil:
		log.FromContext(ctx).Warn().Err(cerr).Str("asset_id", seed.ID).Msg("cluster coverage unreadable; blast reason says its workloads are unknown")
		return &BlastUnwalkableError{Type: ue.Type, Why: ue.Why + "; whether its workloads were read is unknown (the Kubernetes coverage read failed)"}
	case !ok || cov.Covered():
		return err
	}
	return &BlastUnwalkableError{Type: ue.Type, Why: ue.Why + "; " + cov.UncoveredBlastReason()}
}
