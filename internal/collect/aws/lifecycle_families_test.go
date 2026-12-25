package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/forget"
)

// A secret scheduled for deletion is gone: it is not emitted, so the
// secretsmanager:secrets claim retires it and resolves its findings.
func TestSecretsManager_PendingDeletionIsNotEmitted(t *testing.T) {
	deleted := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	f := &fakeSecretsManager{entry: &smtypes.SecretListEntry{
		ARN: awssdk.String("arn:aws:secretsmanager:eu-west-1:111111111111:secret:old-abc123"), Name: awssdk.String("old"),
		DeletedDate: &deleted,
	}}
	got, err := collectSecretsManagerSecrets(context.Background(), f, "eu-west-1", "111111111111", time.Now())
	require.NoError(t, err)
	require.Empty(t, got)
}

// Every catalogue family is one forget accepts for deletion, with exactly the
// types the collector declares: a family forget does not know retires
// nothing, and a drifted type list would retire a type the claim never
// enumerated.
func TestCatalogueFamiliesMatchForget(t *testing.T) {
	declared := 0
	for _, svc := range regionalServices {
		if svc.family == "" {
			continue
		}
		declared++
		sc, ok := forget.ParseScope("eu-west-1/" + svc.family)
		require.True(t, ok, "%s: family %q is not in forget's enforceable families", svc.name, svc.family)
		require.ElementsMatch(t, svc.types, sc.Family.Types, svc.name)
		require.True(t, sc.Family.RegionScoped, svc.name)
		require.True(t, sc.Family.PartialSweepSafe, svc.name)
	}
	require.GreaterOrEqual(t, declared, 50, "the catalogue's complete listings")
}

// The per-region tasks outside the catalogue that claim completeness: their
// families must be enforceable too, or the claim is inert.
func TestRegionalTaskFamiliesAreEnforceable(t *testing.T) {
	for family, types := range map[string][]string{
		"ec2:volumes":      {"ebs_volume"},
		"ec2:snapshots":    {"ebs_snapshot"},
		"lambda:functions": {"lambda_function"},
		"eks:clusters":     {"eks_cluster"},
	} {
		sc, ok := forget.ParseScope("eu-west-1/" + family)
		require.True(t, ok, family)
		require.Equal(t, types, sc.Family.Types, family)
		require.True(t, sc.Family.PartialSweepSafe, family)
	}
}

// An account-less sweep makes no catalogue completeness claim: its built ids
// carry no account, so another connector can hold the same id.
func TestRegionalServiceTasks_NoClaimWithoutAccount(t *testing.T) {
	saved := regionalServices
	t.Cleanup(func() { regionalServices = saved })
	regionalServices = []regionalService{{name: "x", host: func(string) string { return "" },
		fn: whole(func(context.Context, map[string]string, string, string, time.Time) ([]asset.Asset, error) {
			return nil, nil
		}),
		family: "secretsmanager:secrets", types: []string{"secretsmanager_secret"}}}
	for _, account := range []string{"", "111111111111"} {
		claims := 0
		h := regionalHooks{
			skip: func(error, string, string) {}, notOffered: func(error, string) {}, unproven: func() {},
			complete: func(string, string, []string, int) { claims++ },
			add:      func([]asset.Asset, bool, string) {},
		}
		for _, task := range regionalServiceTasks(context.Background(), nil, "eu-west-1", account, time.Now(), h) {
			task()
		}
		if account == "" {
			require.Zero(t, claims)
		} else {
			require.Equal(t, 1, claims)
		}
	}
}
