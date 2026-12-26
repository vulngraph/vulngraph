package connector

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

func (r *PGRepo) UnclaimedKubernetes(ctx context.Context) ([]storedConnector, error) {
	rows, err := r.q.UnclaimedKubernetesConnectors(ctx)
	if err != nil {
		return nil, fmt.Errorf("UnclaimedKubernetes: %w", err)
	}
	out := make([]storedConnector, len(rows))
	for i, row := range rows {
		out[i] = storedConnector{Connector: Connector{ID: row.ID}, ConfigCiphertext: row.ConfigEnc}
	}
	return out, nil
}

func (r *PGRepo) ReserveKubernetesScope(ctx context.Context, id, scope string) error {
	owner, err := r.q.KubernetesScopeOwner(ctx, scope)
	if err == nil && owner == id {
		return nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("ReserveKubernetesScope: read owner: %w", err)
	}
	return reserveKubernetesScope(ctx, r.q, id, scope, true)
}

func reserveKubernetesScope(ctx context.Context, q *sqlcgen.Queries, id, scope string, legacy bool) error {
	n, err := q.ReserveKubernetesScope(ctx, sqlcgen.ReserveKubernetesScopeParams{ConnectorID: id, Scope: scope, LegacyUnverified: legacy})
	var pgErr *pgconn.PgError
	if n == 0 && err == nil || errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
		return fmt.Errorf("%w: %q is reserved or the connector already owns another scope; use a distinct cluster_name", ErrKubernetesScopeConflict, scope)
	}
	if err != nil {
		return fmt.Errorf("reserve Kubernetes scope: %w", err)
	}
	return nil
}

func (r *PGRepo) VerifyKubernetesCluster(ctx context.Context, id, scope, uid string) error {
	n, err := r.q.VerifyKubernetesCluster(ctx, sqlcgen.VerifyKubernetesClusterParams{ConnectorID: id, Scope: scope, Uid: uid})
	if err != nil {
		return fmt.Errorf("verify Kubernetes cluster: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("%w: %q belongs to another connector or kube-system UID; verify the cluster or choose a distinct cluster_name", ErrKubernetesScopeConflict, scope)
	}
	return nil
}

func (r *PGRepo) HasKubernetesInventoryScope(ctx context.Context, id string) (bool, error) {
	return r.q.HasKubernetesInventoryScope(ctx, id)
}

// KubernetesScopes returns every registered scope with its owner id and
// verified UID; the owner's state is the service's to join.
func (r *PGRepo) KubernetesScopes(ctx context.Context) ([]KubernetesScopeState, error) {
	rows, err := r.q.KubernetesScopes(ctx)
	if err != nil {
		return nil, fmt.Errorf("KubernetesScopes: %w", err)
	}
	out := make([]KubernetesScopeState, len(rows))
	for i, row := range rows {
		out[i] = KubernetesScopeState{Scope: row.Scope, ConnectorID: row.ConnectorID, KubeSystemUID: row.KubeSystemUid}
	}
	return out, nil
}

func (r *PGRepo) QuarantinedKubernetesPods(ctx context.Context, id, scope string) ([]string, error) {
	return r.q.QuarantinedKubernetesPods(ctx, sqlcgen.QuarantinedKubernetesPodsParams{ConnectorID: id, Scope: scope})
}
