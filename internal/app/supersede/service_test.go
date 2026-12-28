package supersede

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeRepo struct {
	recorded map[Pair]time.Time
	checked  map[string]bool
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{recorded: map[Pair]time.Time{}, checked: map[string]bool{}}
}

func (f *fakeRepo) Record(_ context.Context, p Pair, at time.Time) error {
	f.recorded[p] = at
	return nil
}

func (f *fakeRepo) RecordedByNew(_ context.Context, newIDs []string) ([]Recorded, error) {
	want := map[string]bool{}
	for _, id := range newIDs {
		want[id] = true
	}
	var out []Recorded
	for p, at := range f.recorded {
		if want[p.NewID] {
			out = append(out, Recorded{Pair: p, OldFirstSeen: at})
		}
	}
	return out, nil
}

func (f *fakeRepo) RecordedByOld(_ context.Context, oldIDs []string) ([]Pair, error) {
	want := map[string]bool{}
	for _, id := range oldIDs {
		want[id] = true
	}
	var out []Pair
	for p := range f.recorded {
		if want[p.OldID] {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeRepo) MarkChecked(_ context.Context, ids []string) error {
	for _, id := range ids {
		f.checked[id] = true
	}
	return nil
}

func (f *fakeRepo) Checked(_ context.Context, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, id := range ids {
		if f.checked[id] {
			out[id] = true
		}
	}
	return out, nil
}

func (f *fakeRepo) Links(context.Context, string) (Links, error) { return Links{}, nil }

// fakeCarrier counts copies, and fails on failNew.
type fakeCarrier struct {
	calls   []Pair
	failNew string
}

func (c *fakeCarrier) CarryFrom(_ context.Context, oldID, newID string) (int64, error) {
	if newID == c.failNew {
		return 0, errors.New("postgres unavailable")
	}
	c.calls = append(c.calls, Pair{OldID: oldID, NewID: newID})
	return 1, nil
}

// Every owning domain copies its rows, then the pair is recorded with the old
// finding's first detection; a recorded pair is never carried again, and a
// new id marked as having no predecessor is never looked up again.
func TestService_CarryOncePerPair(t *testing.T) {
	repo, sup, notes := newFakeRepo(), &fakeCarrier{}, &fakeCarrier{}
	svc := NewService(repo, NamedCarrier{Name: "suppression", Carrier: sup}, NamedCarrier{Name: "notes", Carrier: notes})
	first := time.Now().Add(-30 * 24 * time.Hour)
	pairs := []Pair{{OldID: "old", NewID: "a"}, {OldID: "old", NewID: "b"}}

	got, failed := svc.Carry(context.Background(), pairs, map[string]time.Time{"old": first})
	require.Empty(t, failed)
	require.Equal(t, Carried{Pairs: 2, Rows: map[string]int64{"suppression": 2, "notes": 2}}, got)
	require.Equal(t, pairs, sup.calls)

	require.NoError(t, svc.MarkNoPredecessor(context.Background(), []string{"d"}))
	pending, seeds, err := svc.Lookup(context.Background(), append(pairs, Pair{OldID: "old", NewID: "c"}, Pair{OldID: "x", NewID: "d"}))
	require.NoError(t, err)
	require.Equal(t, []Pair{{OldID: "old", NewID: "c"}}, pending)
	require.Equal(t, first, seeds["a"], "a recorded pair seeds the new finding's first detection")

	superseded, err := svc.SupersededOf(context.Background(), []string{"old", "a"})
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"old": true}, superseded)
}

// A pair any carrier fails on is not recorded and is reported; the others
// carry on. An invalid pair is refused, never recorded.
func TestService_CarryFailureAndInvalidPairs(t *testing.T) {
	repo := newFakeRepo()
	svc := NewService(repo, NamedCarrier{Name: "notes", Carrier: &fakeCarrier{failNew: "b"}})
	got, failed := svc.Carry(context.Background(), []Pair{{OldID: "old", NewID: "a"}, {OldID: "old", NewID: "b"}, {OldID: "old", NewID: "c"}}, nil)
	require.Equal(t, 2, got.Pairs)
	require.Len(t, failed, 1)
	require.Equal(t, Pair{OldID: "old", NewID: "b"}, failed[0].Pair)
	recorded, err := svc.Recorded(context.Background(), []Pair{{OldID: "old", NewID: "a"}, {OldID: "old", NewID: "b"}})
	require.NoError(t, err)
	require.Equal(t, map[Pair]bool{{OldID: "old", NewID: "a"}: true}, recorded)

	for _, p := range []Pair{{OldID: "", NewID: "a"}, {OldID: "x", NewID: ""}, {OldID: "x", NewID: "x"}} {
		_, failed := svc.Carry(context.Background(), []Pair{p}, nil)
		require.Len(t, failed, 1)
		require.ErrorIs(t, failed[0].Err, ErrInvalidPair)
	}
}
