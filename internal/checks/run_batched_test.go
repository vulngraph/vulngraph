package checks

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// batchedFixture mixes assets whose findings stay per asset with pods whose
// findings roll up to one per workload, so batching has both kinds to order.
func batchedFixture() []asset.Asset {
	var assets []asset.Asset
	for i := range 7 {
		assets = append(assets,
			asset.Asset{ID: fmt.Sprintf("i-%d", i), Type: "ec2_instance", Provider: asset.ProviderAWS, PublicIP: "1.2.3.4", Region: "eu-west-1",
				Metadata: map[string]string{"http_tokens": "required", "iam_instance_profile": "p", "state": "running"}},
			asset.Asset{ID: fmt.Sprintf("org/repo-%d", i), Type: "github_repo", Provider: asset.ProviderGitHub,
				Metadata: map[string]string{"visibility": "public", "branch_protection": "enabled"}},
			asset.Asset{ID: fmt.Sprintf("c/pod/ns/api-%d", i), Type: "k8s_pod", Provider: asset.ProviderKubernetes, Region: "c",
				Metadata: map[string]string{"namespace": "ns", "owner_kind": "Deployment", "owner_name": "api",
					"run_as_non_root": "false", "privileged": "true", "host_network": "true"}})
	}
	return assets
}

func TestRunBatchedEmitsWhatRunReturnsInBoundedBatches(t *testing.T) {
	r, assets := Default(), batchedFixture()
	want := r.Run(assets, fixedTime)
	require.NotEmpty(t, want)
	var rolledUp int
	for _, f := range want {
		if f.ResourceID == "c/deployment/ns/api" {
			rolledUp++
		}
	}
	require.NotZero(t, rolledUp, "the fixture must exercise the workload roll-up")

	for _, size := range []int{1, 2, 5, len(want) - 1, len(want), len(want) + 1, 0} {
		t.Run(fmt.Sprintf("size %d", size), func(t *testing.T) {
			var got []finding.Finding
			require.NoError(t, r.RunBatched(assets, fixedTime, size, func(batch []finding.Finding) error {
				require.NotEmpty(t, batch)
				require.LessOrEqual(t, len(batch), max(size, 1))
				got = append(got, batch...)
				// The caller may release a batch once it has consumed it.
				clear(batch)
				return nil
			}))
			require.Equal(t, want, got)
		})
	}
}

func TestRunBatchedStopsAtTheFirstError(t *testing.T) {
	boom := errors.New("boom")
	calls := 0
	err := Default().RunBatched(batchedFixture(), fixedTime, 1, func([]finding.Finding) error {
		calls++
		if calls == 3 {
			return boom
		}
		return nil
	})
	require.ErrorIs(t, err, boom)
	require.Equal(t, 3, calls)
}

func TestRunBatchedEmitsNothingForNoFindings(t *testing.T) {
	require.NoError(t, Default().RunBatched(nil, fixedTime, 10, func([]finding.Finding) error {
		t.Fatal("no batch for no findings")
		return nil
	}))
}
