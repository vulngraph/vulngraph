package connector

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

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

func (f *fakeRepo) KubernetesScopes(context.Context) ([]KubernetesScopeState, error) {
	out := make([]KubernetesScopeState, 0, len(f.k8sOwners))
	for scope, owner := range f.k8sOwners {
		out = append(out, KubernetesScopeState{Scope: scope, ConnectorID: owner, KubeSystemUID: f.k8sUIDs[scope]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out, nil
}

// A scope's state is its owner's: a deleted owner reads as no connector, a
// disabled one as disabled, and a failing one carries its health and error.
func TestKubernetesScopeStatesJoinTheOwner(t *testing.T) {
	repo := newFakeRepo()
	cipher, err := NewCipher(testKey(t))
	require.NoError(t, err)
	svc := NewService(repo, cipher)
	ctx := t.Context()
	healthy, err := svc.Create(ctx, TypeKubernetes, "healthy", map[string]string{"cluster_name": "a"}, "")
	require.NoError(t, err)
	failing, err := svc.Create(ctx, TypeKubernetes, "failing", map[string]string{"cluster_name": "b"}, "")
	require.NoError(t, err)
	gone, err := svc.Create(ctx, TypeKubernetes, "gone", map[string]string{"cluster_name": "c"}, "")
	require.NoError(t, err)
	for _, c := range []Connector{healthy, failing, gone} {
		require.NoError(t, svc.ReserveKubernetesInventory(ctx, c))
	}
	require.NoError(t, svc.VerifyKubernetesInventory(ctx, healthy, "a", "uid-a"))
	require.NoError(t, svc.RecordSync(ctx, healthy.ID, nil, time.Now(), false, false))
	require.NoError(t, svc.RecordSync(ctx, failing.ID, errors.New("list pods: forbidden"), time.Now(), false, false))
	require.NoError(t, svc.Delete(ctx, gone.ID))

	states, err := svc.KubernetesScopeStates(ctx)
	require.NoError(t, err)
	require.Len(t, states, 3)
	require.Equal(t, KubernetesScopeState{Scope: "a", KubeSystemUID: "uid-a", ConnectorID: healthy.ID, ConnectorName: "healthy", Enabled: true, Health: HealthOK}, states[0])
	require.Equal(t, failing.ID, states[1].ConnectorID)
	require.Equal(t, HealthError, states[1].Health)
	require.Contains(t, states[1].SyncError, "forbidden")
	require.Equal(t, KubernetesScopeState{Scope: "c"}, states[2], "a deleted owner is no connector, not a healthy one")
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
