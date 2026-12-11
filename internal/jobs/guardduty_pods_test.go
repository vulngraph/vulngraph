package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakePodAlign struct {
	assets  []asset.Asset
	live    map[string]bool
	listErr error
	byIDErr error
}

func (f *fakePodAlign) ListByType(_ context.Context, typ string, _ int) ([]asset.Asset, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	var out []asset.Asset
	for _, a := range f.assets {
		if a.Type == typ {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakePodAlign) ByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	if f.byIDErr != nil {
		return nil, f.byIDErr
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []asset.Asset
	for _, a := range f.assets {
		if want[a.ID] {
			out = append(out, a)
		}
	}
	return out, nil
}

func (f *fakePodAlign) LiveIDs(_ context.Context, ids []string) ([]string, error) {
	var out []string
	for _, id := range ids {
		if f.live[id] {
			out = append(out, id)
		}
	}
	return out, nil
}

const (
	eksARN    = "arn:aws:eks:eu-west-1:111122223333:cluster/prod"
	eksIssuer = "https://oidc.eks.eu-west-1.amazonaws.com/id/ABC123"
)

func eksContainerFinding(ns, pod string) finding.Finding {
	return finding.Finding{
		ID: "gd-" + pod, Source: guardDutySource, Type: "threat", ResourceType: "container",
		ResourceID: eksARN + "/pod/" + ns + "/" + pod + "/container/app",
		CheckID:    "Execution:Runtime/ReverseShell",
	}
}

func alignFixture() *fakePodAlign {
	return &fakePodAlign{
		assets: []asset.Asset{
			{ID: "prod-eu/cluster", Type: "k8s_cluster", Region: "prod-eu", Metadata: map[string]string{"oidc_issuer": eksIssuer + "/"}},
			{ID: "prod-eu/pod/payments/api-7d9", Name: "api-7d9", Type: "k8s_pod", Region: "prod-eu"},
			{ID: "prod-eu/pod/payments/gone", Name: "gone", Type: "k8s_pod", Region: "prod-eu"},
		},
		live: map[string]bool{"prod-eu/pod/payments/api-7d9": true},
	}
}

// The EKS ARN-keyed container id is rewritten onto the Kubernetes connector's
// own pod id when both sides state the same OIDC issuer and the pod is live.
func TestAlignGuardDutyPods_JoinsOnIssuer(t *testing.T) {
	swept := []asset.Asset{{ID: eksARN, Type: "eks_cluster", Metadata: map[string]string{"oidc_issuer": eksIssuer}}}
	fs := []finding.Finding{
		eksContainerFinding("payments", "api-7d9"),
		eksContainerFinding("payments", "gone"),
		eksContainerFinding("payments", "never-collected"),
		{ID: "ecs", Source: guardDutySource, ResourceType: "container", ResourceID: "0123abcd"},
	}
	alignGuardDutyPods(context.Background(), alignFixture(), swept, fs)

	require.Equal(t, "prod-eu/pod/payments/api-7d9", fs[0].ResourceID)
	require.Equal(t, "k8s_pod", fs[0].ResourceType)
	require.Equal(t, "api-7d9", fs[0].ResourceName)
	require.Equal(t, eksARN+"/pod/payments/api-7d9/container/app", fs[0].Metadata["guardduty_resource_id"])
	require.Equal(t, "app", fs[0].Metadata["container_name"])
	require.Equal(t, "gd-api-7d9", fs[0].ID, "the finding id is kept")

	require.Equal(t, "container", fs[1].ResourceType, "a pod that is not live is not attached to")
	require.Equal(t, "container", fs[2].ResourceType, "a pod the inventory does not hold stays unjoined")
	require.Equal(t, "0123abcd", fs[3].ResourceID, "an ECS container id has no reliable join and is untouched")
}

// The EKS cluster's issuer may come from the stored asset when this sweep did
// not collect it.
func TestAlignGuardDutyPods_StoredEKSCluster(t *testing.T) {
	store := alignFixture()
	store.assets = append(store.assets, asset.Asset{ID: eksARN, Type: "eks_cluster", Metadata: map[string]string{"oidc_issuer": eksIssuer}})
	fs := []finding.Finding{eksContainerFinding("payments", "api-7d9")}
	alignGuardDutyPods(context.Background(), store, nil, fs)
	require.Equal(t, "k8s_pod", fs[0].ResourceType)
}

// Anything short of one exact match aligns nothing.
func TestAlignGuardDutyPods_RefusesAmbiguityAndErrors(t *testing.T) {
	swept := []asset.Asset{{ID: eksARN, Type: "eks_cluster", Metadata: map[string]string{"oidc_issuer": eksIssuer}}}
	for name, mutate := range map[string]func(*fakePodAlign){
		"two clusters claim the issuer": func(f *fakePodAlign) {
			f.assets = append(f.assets, asset.Asset{ID: "other/cluster", Type: "k8s_cluster", Region: "other", Metadata: map[string]string{"oidc_issuer": eksIssuer}})
		},
		"no cluster states an issuer": func(f *fakePodAlign) { f.assets[0].Metadata = nil },
		"cluster listing fails":       func(f *fakePodAlign) { f.listErr = errors.New("ch down") },
		"pod read fails":              func(f *fakePodAlign) { f.byIDErr = errors.New("ch down") },
		"pod in another cluster": func(f *fakePodAlign) {
			f.assets[1].Region = "elsewhere"
		},
		"not a pod": func(f *fakePodAlign) { f.assets[1].Type = "k8s_deployment" },
	} {
		t.Run(name, func(t *testing.T) {
			store := alignFixture()
			mutate(store)
			fs := []finding.Finding{eksContainerFinding("payments", "api-7d9")}
			alignGuardDutyPods(context.Background(), store, swept, fs)
			require.Equal(t, "container", fs[0].ResourceType)
			require.Equal(t, eksARN+"/pod/payments/api-7d9/container/app", fs[0].ResourceID)
		})
	}
	// No EKS issuer at all: nothing to join on.
	fs := []finding.Finding{eksContainerFinding("payments", "api-7d9")}
	alignGuardDutyPods(context.Background(), alignFixture(), nil, fs)
	require.Equal(t, "container", fs[0].ResourceType)
}

func TestParseGuardDutyPodID(t *testing.T) {
	ref, ok := parseGuardDutyPodID(eksARN + "/pod/ns/p/container/c")
	require.True(t, ok)
	require.Equal(t, guardDutyPodRef{clusterARN: eksARN, namespace: "ns", pod: "p", container: "c"}, ref)
	for _, bad := range []string{"", "0123", eksARN, eksARN + "/pod/ns/p", "prod/pod/ns/p/container/c", eksARN + "/pod/ns/p/container/"} {
		_, ok := parseGuardDutyPodID(bad)
		require.False(t, ok, bad)
	}
}
