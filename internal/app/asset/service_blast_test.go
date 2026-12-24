package asset

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func assertBlastAccounts(t *testing.T, full BlastRadius, counts BlastAccountCounts) {
	t.Helper()
	want, unknown := map[string]int{}, 0
	for _, a := range full.Assets {
		if a.ID == full.SeedID {
			continue
		}
		if a.AccountID == "" {
			unknown++
		} else {
			want[a.AccountID]++
		}
	}
	require.Equal(t, len(full.Assets)-1, counts.Total)
	require.Equal(t, full.Truncated, counts.Truncated)
	for account, n := range want {
		require.Equal(t, n, counts.ByAccount[account], account)
	}
	gotUnknown := 0
	for account, n := range counts.ByAccount {
		if _, known := want[account]; !known {
			require.Equal(t, 1, n, "accountless nodes must not share a discount")
			gotUnknown++
		}
	}
	require.Equal(t, unknown, gotUnknown)
}

func TestBlastAccountSummaryMatchesFullWalk(t *testing.T) {
	for _, size := range []int{0, 20, 520} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			repo := newFakeRepo()
			repo.addAsset("seed")
			for i := range size {
				id := fmt.Sprint(i)
				if i%7 != 0 {
					account := ""
					if i%5 != 0 {
						account = fmt.Sprint("account-", i%3)
					}
					repo.assets[id] = Asset{ID: id, AccountID: account, Name: id}
				}
				repo.link("seed", id, "routes_to")
				repo.link(id, "seed", "routes_to")
			}
			svc := NewService(repo)
			for _, depth := range []int{0, 1, 2, 3} {
				full, err := svc.BlastRadius(t.Context(), "seed", depth)
				require.NoError(t, err)
				counts, err := svc.BlastRadiusAccounts(t.Context(), "seed", depth)
				require.NoError(t, err)
				assertBlastAccounts(t, full, counts)
			}
		})
	}
}

type failedAccountRepo struct {
	*fakeRepo
	calls   int
	lookups [][]string
	failAt  int
	err     error
}

func (r *failedAccountRepo) AccountTypesByIDs(ctx context.Context, ids []string) (map[string]AccountType, error) {
	r.calls++
	r.lookups = append(r.lookups, append([]string(nil), ids...))
	if r.calls == r.failAt {
		return nil, r.err
	}
	return r.fakeRepo.AccountTypesByIDs(ctx, ids)
}

func TestBlastAccountFailuresCannotEstablishDistribution(t *testing.T) {
	svc := NewService(newFakeRepo())
	_, err := svc.BlastRadiusAccounts(t.Context(), "missing", 2)
	require.ErrorIs(t, err, ErrNotFound)
	repo := &failedAccountRepo{fakeRepo: newFakeRepo(), failAt: 1, err: errors.New("read failed")}
	repo.addAsset("seed")
	repo.addAsset("other")
	repo.link("seed", "other", "routes_to")
	counts, err := NewService(repo).BlastRadiusAccounts(t.Context(), "seed", 2)
	require.ErrorIs(t, err, repo.err)
	require.Nil(t, counts.ByAccount)
}

func TestBlastAccountSummaryReadsSeedAndAccountsTogether(t *testing.T) {
	repo := &failedAccountRepo{fakeRepo: newFakeRepo()}
	repo.addAsset("seed")
	repo.addAsset("other")
	repo.link("seed", "other", "routes_to")
	counts, err := NewService(repo).BlastRadiusAccounts(t.Context(), "seed", 2)
	require.NoError(t, err)
	require.Equal(t, 1, counts.Total)
	require.Equal(t, 2, repo.calls, "the seed's type, then one current-version read that validates the seed and hydrates accounts")
	require.Equal(t, []string{"seed"}, repo.lookups[0], "the seed is read by its narrow projection, never the full row")
	require.ElementsMatch(t, []string{"seed", "other"}, repo.lookups[1])
	delete(repo.assets, "seed")
	counts, err = NewService(repo).BlastRadiusAccounts(t.Context(), "seed", 2)
	require.ErrorIs(t, err, ErrNotFound, "orphaned edges must not establish a measured distribution for an absent seed")
	require.Nil(t, counts.ByAccount)
}

// A walk that reaches nothing reads the seed once, not a second time to
// hydrate nobody (it read it twice); and a seed whose current row the caller
// holds is not read for its type at all, that row answering exactly as the
// read does. Enrichment's zero-count confirmations, the bulk of its
// ClickHouse blast walks, are the first case.
func TestBlastAccountSummarySeedReads(t *testing.T) {
	newRepo := func(withEdge bool) *failedAccountRepo {
		repo := &failedAccountRepo{fakeRepo: newFakeRepo()}
		repo.assets["seed"] = Asset{ID: "seed", Type: "iam_role", AccountID: "1", FirstDiscoveredAt: longBeforeAnySweep}
		repo.assets["other"] = Asset{ID: "other", Type: "s3_bucket", AccountID: "2"}
		if withEdge {
			repo.link("seed", "other", "routes_to")
		}
		return repo
	}
	cases := []struct {
		name      string
		withEdge  bool
		held      bool
		wantReads int
	}{
		{"zero walk", false, false, 1},
		{"zero walk, row held", false, true, 0},
		{"walk", true, false, 2},
		{"walk, row held", true, true, 1},
	}
	var want [2]BlastAccountCounts
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			repo := newRepo(c.withEdge)
			ctx := t.Context()
			if c.held {
				ctx = WithCurrentRow(ctx, repo.assets["seed"])
			}
			counts, err := NewService(repo).BlastRadiusAccounts(ctx, "seed", 2)
			require.NoError(t, err)
			require.Equal(t, c.wantReads, repo.calls)
			i := 0
			if c.withEdge {
				i = 1
			}
			if !c.held {
				want[i] = counts
				return
			}
			require.Equal(t, want[i], counts, "the held row answers exactly as the read did")
		})
	}
}
