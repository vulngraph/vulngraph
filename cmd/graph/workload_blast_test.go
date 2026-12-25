package main

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type rowBlast struct{ called *bool }

func (r rowBlast) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	*r.called = true
	return asset.BlastRadius{SeedID: "x"}, nil
}

func (rowBlast) ResolveID(_ context.Context, id string) (string, error) { return id, nil }

type podsBlast struct {
	ok  bool
	err error
}

func (p podsBlast) WorkloadBlastRadius(context.Context, string, string) (asset.BlastRadius, bool, error) {
	return asset.BlastRadius{SeedID: "deploy", Via: []string{"pod"}, Assets: []asset.Asset{{ID: "deploy"}, {ID: "pod"}, {ID: "role"}}}, p.ok, p.err
}

// The reasoner's and the finding page's blast walk of a workload controller is
// its pods' reach, the walk the asset page counts; anything else is walked by
// the engine or ClickHouse as before, and an unread pod list is an error.
func TestWorkloadAwareBlast(t *testing.T) {
	var called bool
	br, err := workloadAwareBlast{BlastRadiusProvider: rowBlast{&called}, workloads: podsBlast{ok: true}}.BlastRadius(context.Background(), "deploy", 0)
	require.NoError(t, err)
	require.False(t, called)
	require.Equal(t, 1, br.ReachableCount())

	_, err = workloadAwareBlast{BlastRadiusProvider: rowBlast{&called}, workloads: podsBlast{}}.BlastRadius(context.Background(), "i-0example", 0)
	require.NoError(t, err)
	require.True(t, called)

	_, err = workloadAwareBlast{BlastRadiusProvider: rowBlast{&called}, workloads: podsBlast{ok: true, err: errors.New("pods unread")}}.BlastRadius(context.Background(), "deploy", 0)
	require.Error(t, err)
}
