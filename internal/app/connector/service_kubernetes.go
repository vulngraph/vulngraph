package connector

import (
	"context"
	"fmt"
)

// KubernetesScope is the exact prefix used in Kubernetes asset IDs and pod
// enumeration proofs. An omitted or empty label has always meant in-cluster.
func KubernetesScope(config map[string]string) string {
	if scope := config["cluster_name"]; scope != "" {
		return scope
	}
	return "in-cluster"
}

// Legacy connector configs are encrypted, so their scopes cannot be assigned
// by SQL migration. Never pick an owner by which worker happens to start first.
func (s *Service) checkLegacyKubernetesScopes(ctx context.Context, id, scope string) error {
	rows, err := s.repo.UnclaimedKubernetes(ctx)
	if err != nil {
		return fmt.Errorf("list unclaimed Kubernetes inventory scopes: %w", err)
	}
	for i := range rows {
		if rows[i].ID == id {
			continue
		}
		if err := s.decryptInto(&rows[i]); err != nil {
			return fmt.Errorf("cannot verify Kubernetes scope of connector %s: %w", rows[i].ID, err)
		}
		if KubernetesScope(rows[i].Config) == scope {
			return fmt.Errorf("%w: %q is also configured on connector %s; configure distinct cluster_name values", ErrKubernetesScopeConflict, scope, rows[i].ID)
		}
	}
	return nil
}

// ReserveKubernetesInventory runs before collection, including streamed findings.
func (s *Service) ReserveKubernetesInventory(ctx context.Context, c Connector) error {
	scope := KubernetesScope(c.Config)
	if err := s.checkLegacyKubernetesScopes(ctx, c.ID, scope); err != nil {
		return err
	}
	return s.repo.ReserveKubernetesScope(ctx, c.ID, scope)
}

// VerifyKubernetesInventory pins a scope to the physical cluster discovered by
// the collector, including after the original connector has been deleted.
func (s *Service) VerifyKubernetesInventory(ctx context.Context, c Connector, scope, uid string) error {
	if expected := c.Config["kube_system_uid"]; expected != "" && expected != uid {
		return fmt.Errorf("%w: %q observed a different kube-system UID than configured; run this sync on the intended cluster", ErrKubernetesScopeConflict, scope)
	}
	if scope != KubernetesScope(c.Config) {
		return fmt.Errorf("%w: collected scope %q differs from configured cluster_name", ErrKubernetesScopeConflict, scope)
	}
	if uid == "" {
		return fmt.Errorf("%w: scope %q cannot verify the kube-system namespace UID; check namespace listing permissions", ErrKubernetesScopeConflict, scope)
	}
	return s.repo.VerifyKubernetesCluster(ctx, c.ID, scope, uid)
}

// QuarantinedKubernetesPods returns historical IDs for a fresh absence check.
// Their old proof alone cannot authorize any action.
func (s *Service) QuarantinedKubernetesPods(ctx context.Context, id, scope string) ([]string, error) {
	return s.repo.QuarantinedKubernetesPods(ctx, id, scope)
}
