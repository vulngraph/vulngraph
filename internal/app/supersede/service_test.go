package supersede

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeRepo struct {
	recorded map[Pair]bool
	carried  []Pair
	failOn   string
}

func (f *fakeRepo) Carry(_ context.Context, p Pair) (Carried, error) {
	if p.NewID == f.failOn {
		return Carried{}, errors.New("postgres unavailable")
	}
	if f.recorded[p] {
		return Carried{}, nil
	}
	f.recorded[p] = true
	f.carried = append(f.carried, p)
	return Carried{Pairs: 1, Suppressions: 1}, nil
}

func (f *fakeRepo) Recorded(_ context.Context, newIDs []string) ([]Pair, error) {
	want := map[string]bool{}
	for _, id := range newIDs {
		want[id] = true
	}
	var out []Pair
	for p := range f.recorded {
		if want[p.NewID] {
			out = append(out, p)
		}
	}
	return out, nil
}

func (f *fakeRepo) Links(context.Context, string) (Links, error) { return Links{}, nil }

func TestService_CarryOncePerPair(t *testing.T) {
	repo := &fakeRepo{recorded: map[Pair]bool{}}
	svc := NewService(repo)
	pairs := []Pair{{OldID: "old", NewID: "a"}, {OldID: "old", NewID: "b"}}

	got, err := svc.Carry(context.Background(), pairs)
	require.NoError(t, err)
	require.Equal(t, Carried{Pairs: 2, Suppressions: 2}, got)

	pending, err := svc.Unrecorded(context.Background(), append(pairs, Pair{OldID: "old", NewID: "c"}))
	require.NoError(t, err)
	require.Equal(t, []Pair{{OldID: "old", NewID: "c"}}, pending)

	again, err := svc.Carry(context.Background(), pairs)
	require.NoError(t, err)
	require.Equal(t, Carried{}, again)
}

// A failure stops the run with the pairs before it carried; the rest stay
// unrecorded for the next run. An invalid pair is refused, never recorded.
func TestService_CarryFailureAndInvalidPairs(t *testing.T) {
	repo := &fakeRepo{recorded: map[Pair]bool{}, failOn: "b"}
	svc := NewService(repo)
	_, err := svc.Carry(context.Background(), []Pair{{OldID: "old", NewID: "a"}, {OldID: "old", NewID: "b"}, {OldID: "old", NewID: "c"}})
	require.Error(t, err)
	require.Equal(t, []Pair{{OldID: "old", NewID: "a"}}, repo.carried)

	for _, p := range []Pair{{OldID: "", NewID: "a"}, {OldID: "x", NewID: ""}, {OldID: "x", NewID: "x"}} {
		_, err := svc.Carry(context.Background(), []Pair{p})
		require.ErrorIs(t, err, ErrInvalidPair)
	}
}
