package enrich_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

type catalogPeers []finding.Finding

func (p catalogPeers) Peers(context.Context, string) ([]finding.Finding, error) { return p, nil }

func TestExposureScoringUsesCatalogEvidence(t *testing.T) {
	now := time.Now()
	bucket := func(provider asset.Provider, typ string, metadata map[string]string) asset.Asset {
		return asset.Asset{ID: "subject", Provider: provider, Type: typ, Metadata: metadata}
	}
	registry := checks.Default()
	for _, tc := range []struct {
		name, check string
		asset       asset.Asset
		exposed     bool
	}{
		{"missing block", "gcp-gcs-public-access-not-prevented", bucket(asset.ProviderGCP, "gcs_bucket", map[string]string{"public_access_prevention_effective": "not_enforced"}), false},
		{"public grant", "gcp-gcs-public-bucket", bucket(asset.ProviderGCP, "gcs_bucket", map[string]string{"public": "true"}), true},
		{"anonymous OCI reads", "oci-bucket-public-read", bucket(asset.ProviderOCI, "oci_bucket", map[string]string{"public_access_type": "ObjectRead"}), true},
		{"anonymous OCI reads by name", "oci-bucket-public-read", bucket(asset.ProviderOCI, "oci_bucket", map[string]string{"public_access_type": "ObjectReadWithoutList"}), true},
		{"possible S3 grant", "aws-s3-public-bucket", bucket(asset.ProviderAWS, "s3_bucket", map[string]string{"public": "true", "public_access": "possible"}), false},
		{"confirmed S3 grant", "aws-s3-public-bucket", bucket(asset.ProviderAWS, "s3_bucket", map[string]string{"public": "true", "public_access": "confirmed"}), true},
		{"open vault grant", "aws-backup-vault-policy-public", bucket(asset.ProviderAWS, "backup_vault", map[string]string{"public_access": "confirmed"}), true},
		{"open table grant", "aws-dynamodb-table-policy-public", bucket(asset.ProviderAWS, "dynamodb_table", map[string]string{"public_access": "confirmed"}), true},
		{"open mount grant", "aws-efs-policy-public", bucket(asset.ProviderAWS, "efs_file_system", map[string]string{"public_access": "confirmed"}), true},
		{"open bus grant", "aws-eventbridge-bus-policy-public", bucket(asset.ProviderAWS, "eventbridge_bus", map[string]string{"public_access": "confirmed"}), true},
		{"open search grant", "aws-opensearch-domain-public", bucket(asset.ProviderAWS, "opensearch_domain", map[string]string{"in_vpc": "false", "public_access": "confirmed"}), true},
		{"restricted search endpoint", "aws-opensearch-domain-public", bucket(asset.ProviderAWS, "opensearch_domain", map[string]string{"in_vpc": "false", "public_access": "possible"}), false},
		{"search policy unread", "aws-opensearch-domain-public", bucket(asset.ProviderAWS, "opensearch_domain", map[string]string{"in_vpc": "false"}), false},
		{"authenticated public brokers", "aws-msk-public-access", bucket(asset.ProviderAWS, "msk_cluster", map[string]string{"public_access_type": "SERVICE_PROVIDED_EIPS", "public_access": "possible"}), false},
		{"unauthenticated public brokers", "aws-msk-public-access", bucket(asset.ProviderAWS, "msk_cluster", map[string]string{"public_access_type": "SERVICE_PROVIDED_EIPS", "public_access": "confirmed"}), true},
		{"open control plane", "gcp-gke-public-endpoint", bucket(asset.ProviderGCP, "gke_cluster", map[string]string{"public_endpoint": "true", "authorized_networks": "false"}), true},
		{"allowlisted control plane", "gcp-gke-private-endpoint-disabled", bucket(asset.ProviderGCP, "gke_cluster", map[string]string{"public_endpoint": "true", "authorized_networks": "true", "authorized_networks_world": "false"}), false},
		{"public repo visibility is source disclosure", "github-public-repo", bucket(asset.ProviderGitHub, "github_repo", map[string]string{"visibility": "public"}), false},
		{"redshift public listener", "aws-redshift-port-world-open", bucket(asset.ProviderAWS, "redshift_cluster", map[string]string{"port_world_open": "true", "publicly_accessible": "true"}), true},
		{"redshift private listener", "aws-redshift-port-world-open", bucket(asset.ProviderAWS, "redshift_cluster", map[string]string{"port_world_open": "true", "publicly_accessible": "false"}), false},
		{"Cloud Run public ingress alone", "gcp-cloudrun-public", bucket(asset.ProviderGCP, "cloudrun_service", map[string]string{"public": "true", "public_access": "possible"}), false},
		{"Cloud Run broad invoker grant", "gcp-cloudrun-unauthenticated", bucket(asset.ProviderGCP, "cloudrun_service", map[string]string{"public": "true", "public_access": "confirmed"}), true},
		{"regional guardrail disabled", "aws-vpc-block-public-access-off", bucket(asset.ProviderAWS, "aws_region_settings", map[string]string{"vpc_block_public_access": "off"}), false},
		{"internet-facing endpoint", "aws-alb-internet-facing", bucket(asset.ProviderAWS, "load_balancer", map[string]string{"scheme": "internet-facing"}), true},
		{"assumed load balancer", "k8s-service-public-loadbalancer", asset.Asset{ID: "subject", Provider: asset.ProviderKubernetes, Type: "k8s_service", PublicIP: "203.0.113.1", Metadata: map[string]string{"type": "LoadBalancer", "scheme_assumed": "true"}}, false},
		{"restricted load balancer", "k8s-service-public-loadbalancer", asset.Asset{ID: "subject", Provider: asset.ProviderKubernetes, Type: "k8s_service", PublicIP: "203.0.113.1", Metadata: map[string]string{"type": "LoadBalancer", "source_restricted": "true"}}, false},
		{"public load balancer", "k8s-service-public-loadbalancer", asset.Asset{ID: "subject", Provider: asset.ProviderKubernetes, Type: "k8s_service", PublicIP: "203.0.113.1", Metadata: map[string]string{"type": "LoadBalancer"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := registry.Run([]asset.Asset{tc.asset}, now)
			var observed finding.Finding
			for _, f := range rows {
				if f.CheckID == tc.check {
					observed = f
					break
				}
			}
			require.NotEmpty(t, observed.ID)
			subject := finding.Finding{ID: "priv", ResourceID: tc.asset.ID, Type: "ciem_privesc"}
			factor, hit, err := (enrich.ToxicCombo{Findings: catalogPeers{subject, observed}}).Evaluate(t.Context(), subject)
			require.NoError(t, err)
			require.Equal(t, tc.exposed, hit)
			if hit {
				require.Equal(t, enrich.ThresholdPipeline, factor.Floor)
			}
			_, boost, err := (enrich.ExposureType{}).Evaluate(t.Context(), observed)
			require.NoError(t, err)
			require.Equal(t, tc.exposed && observed.Severity == finding.SeverityMedium, boost)
			observed.FirstDetectedAt = now.Add(-100 * 24 * time.Hour)
			_, demote, err := (enrich.FindingAge{Now: func() time.Time { return now }}).Evaluate(t.Context(), observed)
			require.NoError(t, err)
			require.Equal(t, !tc.exposed, demote)
		})
	}
}

func TestUnknownPolicyCannotProduceConfirmedGrant(t *testing.T) {
	registry := checks.Default()
	for _, id := range []string{"aws-efs-policy-public", "aws-backup-vault-policy-public", "aws-dynamodb-table-policy-public", "aws-eventbridge-bus-policy-public", "gcp-cloudrun-unauthenticated"} {
		check, ok := registry.ByID(id)
		require.True(t, ok)
		for _, grade := range []string{"", "unknown", "possible", "none"} {
			m := map[string]string{}
			if grade != "" {
				m["public_access"] = grade
			}
			a := asset.Asset{ID: "subject", Provider: check.Provider, Type: check.AssetType, Metadata: m}
			for _, f := range registry.Run([]asset.Asset{a}, time.Now()) {
				require.NotEqual(t, id, f.CheckID, "grade %q", grade)
			}
		}
	}
}

func TestUnknownGKEAllowlistIsNotExposure(t *testing.T) {
	a := asset.Asset{ID: "cluster", Type: "gke_cluster", Provider: asset.ProviderGCP, Metadata: map[string]string{"public_endpoint": "true"}}
	for _, f := range checks.Default().Run([]asset.Asset{a}, time.Now()) {
		require.NotContains(t, []string{"gcp-gke-public-endpoint", "gcp-gke-private-endpoint-disabled"}, f.CheckID)
	}
	legacy := finding.Finding{ID: "legacy", ResourceID: a.ID, Source: "cspm", Type: "exposure", CheckID: "gcp-gke-public-endpoint", Severity: finding.SeverityHigh}
	require.False(t, enrich.ConfirmsResourceExposure(legacy, a.ID))
}
