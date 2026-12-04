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
		{"possible S3 grant", "aws-s3-public-bucket", bucket(asset.ProviderAWS, "s3_bucket", map[string]string{"public": "true", "public_access": "possible"}), false},
		{"confirmed S3 grant", "aws-s3-public-bucket", bucket(asset.ProviderAWS, "s3_bucket", map[string]string{"public": "true", "public_access": "confirmed"}), true},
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
