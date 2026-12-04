package connector

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func (f *fakeRepo) UnclaimedKubernetes(context.Context) ([]storedConnector, error) {
	var rows []storedConnector
	for _, row := range f.rows {
		claimed := false
		for _, owner := range f.k8sOwners {
			if owner == row.ID {
				claimed = true
			}
		}
		if row.Type == TypeKubernetes && !claimed {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func (f *fakeRepo) ReserveKubernetesScope(_ context.Context, id, scope string) error {
	owner := f.k8sOwners[scope]
	_, live := f.rows[owner]
	if owner != "" && owner != id && (live || f.k8sUIDs[scope] == "") {
		return ErrKubernetesScopeConflict
	}
	f.k8sOwners[scope] = id
	return nil
}

func (f *fakeRepo) VerifyKubernetesCluster(_ context.Context, id, scope, uid string) error {
	if f.k8sOwners[scope] != id || f.k8sUIDs[scope] != "" && f.k8sUIDs[scope] != uid {
		return ErrKubernetesScopeConflict
	}
	f.k8sUIDs[scope] = uid
	return nil
}

func TestKubernetesInventoryNamespaceSurvivesConnectorRecreation(t *testing.T) {
	repo := newFakeRepo()
	cipher, err := NewCipher(testKey(t))
	require.NoError(t, err)
	svc := NewService(repo, cipher)
	ctx := t.Context()
	a, err := svc.Create(ctx, TypeKubernetes, "alpha", nil, "")
	require.NoError(t, err)
	_, err = svc.Create(ctx, TypeKubernetes, "beta", map[string]string{"cluster_name": "in-cluster"}, "")
	require.ErrorIs(t, err, ErrKubernetesScopeConflict)
	require.NoError(t, svc.ReserveKubernetesInventory(ctx, a))
	require.ErrorIs(t, svc.VerifyKubernetesInventory(ctx, a, "in-cluster", ""), ErrKubernetesScopeConflict)
	require.NoError(t, svc.VerifyKubernetesInventory(ctx, a, "in-cluster", "uid-a"))
	require.NoError(t, svc.Delete(ctx, a.ID))
	replacement, err := svc.Create(ctx, TypeKubernetes, "replacement", nil, "")
	require.NoError(t, err)
	require.ErrorIs(t, svc.VerifyKubernetesInventory(ctx, replacement, "in-cluster", "uid-b"), ErrKubernetesScopeConflict)
	require.NoError(t, svc.VerifyKubernetesInventory(ctx, replacement, "in-cluster", "uid-a"))
	other, err := svc.Create(ctx, TypeKubernetes, "beta", map[string]string{"cluster_name": "region/prod", "kube_system_uid": "uid-b"}, "")
	require.NoError(t, err)
	require.ErrorIs(t, svc.VerifyKubernetesInventory(ctx, other, "region/prod", "uid-a"), ErrKubernetesScopeConflict)
	require.NoError(t, svc.VerifyKubernetesInventory(ctx, other, "region/prod", "uid-b"))
}

func TestAmbiguousLegacyKubernetesScopesFailClosed(t *testing.T) {
	repo := newFakeRepo()
	cipher, err := NewCipher(testKey(t))
	require.NoError(t, err)
	svc := NewService(repo, cipher)
	ctx := t.Context()
	a, err := repo.Create(ctx, Connector{Type: TypeKubernetes, Name: "alpha"}, func(id string) ([]byte, error) { return svc.encryptConfig(id, nil) })
	require.NoError(t, err)
	b, err := repo.Create(ctx, Connector{Type: TypeKubernetes, Name: "beta"}, func(id string) ([]byte, error) {
		return svc.encryptConfig(id, map[string]string{"cluster_name": "in-cluster"})
	})
	require.NoError(t, err)
	require.ErrorIs(t, svc.ReserveKubernetesInventory(ctx, a.Connector), ErrKubernetesScopeConflict)
	require.ErrorIs(t, svc.ReserveKubernetesInventory(ctx, b.Connector), ErrKubernetesScopeConflict)
	require.Empty(t, repo.k8sOwners)
	b.ConfigCiphertext = []byte("unreadable")
	repo.rows[b.ID] = b
	require.ErrorContains(t, svc.ReserveKubernetesInventory(ctx, a.Connector), "cannot verify")
	require.ErrorContains(t, svc.Delete(ctx, b.ID), "restore the encryption key")
	require.Contains(t, repo.rows, b.ID)
	require.Empty(t, repo.k8sOwners)
}

func (f *fakeRepo) HasKubernetesInventoryScope(_ context.Context, id string) (bool, error) {
	for _, owner := range f.k8sOwners {
		if owner == id {
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeRepo) QuarantinedKubernetesPods(context.Context, string, string) ([]string, error) {
	return nil, nil
}
