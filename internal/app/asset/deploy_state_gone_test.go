package asset

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var goneNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// scoped is an EKS cluster collected by one connector from one account.
func scoped(id, connector, account string, seen time.Time) Asset {
	return Asset{ID: id, Name: id, Type: "eks_cluster", AccountID: account, LastSeen: seen,
		Metadata: map[string]string{"prov_connector_id": connector}}
}

var inventoriedECS = Asset{ID: "ecs", Type: "ecs_cluster", AccountID: "b", LastSeen: goneNow,
	Metadata: map[string]string{"standalone_tasks": "0", "prov_connector_id": "conn-b"}}

// Connector A dies while connector B keeps the same types fresh. A's runtimes
// age against A's own scope, so none is gone and its images cannot read absent.
func TestBuildWorkloadInventory_DeadConnectorDoesNotHideALiveCluster(t *testing.T) {
	seen := goneNow.Add(-inventoryGoneAfter - 48*time.Hour)
	a := scoped("eks-a", "conn-a", "acct", seen)
	b := scoped("eks-b", "conn-b", "acct", goneNow)
	byType := map[string][]Asset{"ecs_cluster": {inventoriedECS}, "eks_cluster": {a, b}}
	hw := map[RuntimeScope]time.Time{ScopeOf(a): seen, ScopeOf(b): goneNow}

	inv := BuildWorkloadInventory(byType, goneNow, hw, nil, false)
	var unread []string
	for _, u := range inv.Unread {
		unread = append(unread, u.ID)
	}
	require.Equal(t, []string{"eks-a", "eks-b"}, unread, "A is not gone, B is simply uninventoried")
	require.False(t, inv.Complete())

	// Proven deleted, the same cluster stops counting.
	inv = BuildWorkloadInventory(byType, goneNow, hw, map[string]bool{"eks-a": true}, false)
	require.Len(t, inv.Unread, 1)
}

// One connector, two accounts: the role into account X is revoked, so X stops
// updating while Y stays fresh. X's clusters are judged against X.
func TestBuildWorkloadInventory_RevokedAccountRoleDoesNotHideItsClusters(t *testing.T) {
	seen := goneNow.Add(-inventoryGoneAfter - 48*time.Hour)
	x := scoped("eks-x", "conn", "acct-x", seen)
	y := scoped("eks-y", "conn", "acct-y", goneNow)
	byType := map[string][]Asset{"ecs_cluster": {inventoriedECS}, "eks_cluster": {x, y}}
	hw := map[RuntimeScope]time.Time{ScopeOf(x): seen, ScopeOf(y): goneNow}

	inv := BuildWorkloadInventory(byType, goneNow, hw, nil, false)
	require.Len(t, inv.Unread, 2)

	// A cluster deleted from a live account IS gone: a fresh peer in its own scope.
	hw[ScopeOf(x)] = goneNow
	inv = BuildWorkloadInventory(byType, goneNow, hw, nil, false)
	require.Len(t, inv.Unread, 1)
	require.Equal(t, "eks-y", inv.Unread[0].ID)
}

type proofs map[string]time.Time

func (p proofs) AssetDeletions(_ context.Context, ids []string) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	for _, id := range ids {
		if at, ok := p[id]; ok {
			out[id] = at
		}
	}
	return out, nil
}

type failingProofs struct{}

func (failingProofs) AssetDeletions(context.Context, []string) (map[string]time.Time, error) {
	return nil, errors.New("pg down")
}

// runtimeRepo fails the high-water read on demand.
type runtimeRepo struct {
	*fakeRepo
	hwErr error
}

func (r runtimeRepo) RuntimeHighWaters(context.Context) (map[RuntimeScope]time.Time, error) {
	if r.hwErr != nil {
		return nil, r.hwErr
	}
	return r.fakeRepo.RuntimeHighWaters(context.Background())
}

func goneService(t *testing.T, repo runtimeRepo, assets ...Asset) *Service {
	t.Helper()
	require.NoError(t, repo.UpsertAssets(context.Background(), assets))
	svc := NewService(repo)
	svc.now = func() time.Time { return goneNow }
	return svc
}

// The service-level path: scope high-water marks and deletion proofs are
// fetched, so a stale cluster is gone only when its own scope has moved on or a
// proof says so.
func TestService_WorkloadInventory_GoneUsesTheScopeHighWaterAndDeletionProofs(t *testing.T) {
	ctx := context.Background()
	old := goneNow.Add(-inventoryGoneAfter - 48*time.Hour)

	// A fresh peer in the same scope: the stale cluster is deleted.
	svc := goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, inventoriedECS,
		scoped("gone", "conn-b", "b", old), scoped("peer", "conn-b", "b", goneNow))
	inv, err := svc.WorkloadInventory(ctx)
	require.NoError(t, err)
	require.Len(t, inv.Unread, 1)
	require.Equal(t, "peer", inv.Unread[0].ID)

	// Alone in its scope, the same stale cluster is not gone.
	svc = goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, inventoriedECS, scoped("alone", "conn-a", "a", old))
	inv, err = svc.WorkloadInventory(ctx)
	require.NoError(t, err)
	require.Len(t, inv.Unread, 1)
	require.Equal(t, "alone", inv.Unread[0].ID)

	// A deletion proof newer than the last sighting makes it gone; a sighting at
	// or after the proof means it came back.
	svc = goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, inventoriedECS, scoped("alone", "conn-a", "a", old))
	svc.WithDeletionProofs(proofs{"alone": old.Add(time.Hour)})
	inv, err = svc.WorkloadInventory(ctx)
	require.NoError(t, err)
	require.Empty(t, inv.Unread)

	svc = goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, inventoriedECS, scoped("back", "conn-a", "a", old))
	svc.WithDeletionProofs(proofs{"back": old.Add(-time.Hour)})
	inv, err = svc.WorkloadInventory(ctx)
	require.NoError(t, err)
	require.Len(t, inv.Unread, 1, "a deletion proof older than the last sighting is a cluster that reappeared")
}

func TestService_WorkloadInventory_UnreadableHighWaterOrProofsIsAnError(t *testing.T) {
	ctx := context.Background()
	old := goneNow.Add(-inventoryGoneAfter - 48*time.Hour)

	svc := goneService(t, runtimeRepo{fakeRepo: newFakeRepo(), hwErr: errors.New("ch down")}, scoped("c", "conn", "a", old))
	_, err := svc.WorkloadInventory(ctx)
	require.Error(t, err, "a stale runtime with unknown scope liveness must not be judged")

	svc = goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, scoped("c", "conn", "a", old))
	svc.WithDeletionProofs(failingProofs{})
	_, err = svc.WorkloadInventory(ctx)
	require.Error(t, err)
}

// ctxRepo fails the read when it runs under a cancelled context.
type ctxRepo struct{ *fakeRepo }

func (r ctxRepo) ListRuntimeAssets(ctx context.Context, limit int) ([]Asset, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	return r.fakeRepo.ListRuntimeAssets(ctx, limit)
}

// The read is shared by every waiting caller, so the first caller's cancelled
// context must not fail it for all of them.
func TestService_WorkloadInventory_SharedReadSurvivesTheFirstCallersCancel(t *testing.T) {
	svc := NewService(ctxRepo{newFakeRepo()})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := svc.WorkloadInventory(ctx)
	require.NoError(t, err)
}

// A region the collector can no longer read (a region-scoped deny, a disabled
// opt-in region) ages only its own scope: a fresh peer of the same type,
// connector and account in another region does not make it gone.
func TestBuildWorkloadInventory_QuietRegionStaysUnread(t *testing.T) {
	seen := goneNow.Add(-inventoryGoneAfter - 48*time.Hour)
	quiet := scoped("eks-quiet", "conn", "acct", seen)
	quiet.Region = "eu-west-1"
	live := scoped("eks-live", "conn", "acct", goneNow)
	live.Region = "us-east-1"
	byType := map[string][]Asset{"ecs_cluster": {inventoriedECS}, "eks_cluster": {quiet, live}}
	hw := map[RuntimeScope]time.Time{ScopeOf(quiet): seen, ScopeOf(live): goneNow}

	inv := BuildWorkloadInventory(byType, goneNow, hw, nil, false)
	require.Len(t, inv.Unread, 2, "fresh region keeps the type alive, a quiet region of the same connector and account stays unread")

	// The service path builds the same scopes from the stored rows.
	svc := goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, inventoriedECS, quiet, live)
	inv, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.Len(t, inv.Unread, 2)
}

// countingProofs records the size of every deletion-proof read.
type countingProofs struct {
	proofs
	sizes *[]int
}

func (c countingProofs) AssetDeletions(ctx context.Context, ids []string) (map[string]time.Time, error) {
	*c.sizes = append(*c.sizes, len(ids))
	return c.proofs.AssetDeletions(ctx, ids)
}

// More stale runtimes than one proof read holds: every id is asked about, in
// reads of at most deletionProofBatch ids.
func TestService_WorkloadInventory_DeletionProofsAreReadInBatches(t *testing.T) {
	old := goneNow.Add(-inventoryGoneAfter - 48*time.Hour)
	assets := []Asset{inventoriedECS}
	all := proofs{}
	for i := range 1201 {
		a := scoped(fmt.Sprintf("eks-%04d", i), "conn", "acct", old)
		assets = append(assets, a)
		all[a.ID] = old.Add(time.Hour)
	}
	svc := goneService(t, runtimeRepo{fakeRepo: newFakeRepo()}, assets...)
	var sizes []int
	svc.WithDeletionProofs(countingProofs{proofs: all, sizes: &sizes})

	inv, err := svc.WorkloadInventory(context.Background())
	require.NoError(t, err)
	require.Empty(t, inv.Unread, "every stale runtime was asked about and proven deleted")
	total := 0
	for _, n := range sizes {
		require.LessOrEqual(t, n, deletionProofBatch)
		total += n
	}
	require.Equal(t, 1201, total)
}
