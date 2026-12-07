package jobs

import (
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks/benchmarks"
	"gopkg.in/yaml.v3"
)

// Each case supplies two normalized observations of the same provider resource.
// The worker, checks, finding resolution and both databases use the production path.
type changeCase struct {
	kind                            connector.Type
	provider                        asset.Provider
	assetType, field, before, after string
	config                          map[string]string
	check, benchmark, control       string
}

var changeCases = []changeCase{
	{
		kind: connector.TypeAWS, provider: "aws", assetType: "security_group",
		field: "ingress", before: `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`, after: "[]",
		config:    map[string]string{"region": "us-east-1", "role_arn": "arn:aws:iam::123456789012:role/test"},
		check:     "aws-security-group-world-open-admin-port",
		benchmark: "cis-aws-foundations", control: "6.3",
	},
	{
		kind: connector.TypeGCP, provider: "gcp", assetType: "gcp_firewall",
		field: "ssh_open_to_internet", before: "true", after: "false",
		config:    map[string]string{"project_id": "test-project"},
		check:     "gcp-firewall-ssh-open-internet",
		benchmark: "cis-gcp-foundation", control: "3.6",
	},
	{
		kind: connector.TypeAzure, provider: "azure", assetType: "security_group",
		field: "ingress", before: `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["*"],"access":"allow","priority":100}]`, after: "[]",
		config:    map[string]string{"subscription_id": "test-subscription"},
		check:     "azure-nsg-ssh-not-open-internet",
		benchmark: "cis-azure-foundations", control: "7.2",
	},
	{
		kind: connector.TypeKubernetes, provider: "kubernetes", assetType: "k8s_pod",
		field: "privileged", before: "true", after: "false",
		check:     "k8s-privileged-container",
		benchmark: "cis-kubernetes", control: "5.2.2",
	},
	{
		kind: connector.TypeGitHub, provider: "github", assetType: "github_repo",
		field: "visibility", before: "public", after: "private",
		config: map[string]string{"app_id": "1", "installation_id": "1", "private_key_pem": "fixture"},
		check:  "github-public-repo",
	},
	{
		kind: connector.TypeGoogleWorkspace, provider: "google", assetType: "human_identity",
		field: "two_step_enrolled", before: "false", after: "true",
		config: map[string]string{"admin_email": "test@example.org", "service_account_json": "{}"},
		check:  "google-user-no-2sv", benchmark: "cis-gcp-foundation", control: "1.3",
	},
	{
		kind: connector.TypeOkta, provider: "okta", assetType: "human_identity",
		field: "mfa_enabled", before: "false", after: "true",
		config: map[string]string{"domain": "example.okta.com", "api_token": "fixture"},
	},
	{
		kind: "oci", provider: "oci", assetType: "oci_bucket",
		field: "public_access_type", before: "ObjectRead", after: "NoPublicAccess",
		config: map[string]string{"tenancy_id": "tenant", "user_id": "user", "compartment_id": "compartment", "namespace": "testns", "region": "eu-frankfurt-1", "fingerprint": "aa:bb", "private_key_pem": "fixture"}, check: "oci-bucket-public-read",
	},
	{
		kind: "cloudflare", provider: "cloudflare", assetType: "dns_record",
		field: "values", before: "old.example.org", after: "new.example.org",
		config: map[string]string{"zone_id": "0123456789abcdef0123456789abcdef", "account_id": "0123456789abcdef0123456789abcdef", "api_token": "fixture"},
	},
}

func TestChangeCasesCoverInventoryConnectors(t *testing.T) {
	raw, err := os.ReadFile("../../openapi/domains/connector.yaml")
	require.NoError(t, err)
	var spec struct {
		Components struct {
			Schemas map[string]struct{ Enum []connector.Type }
		}
	}
	require.NoError(t, yaml.Unmarshal(raw, &spec))
	inventory := []connector.Type{}
	for _, kind := range spec.Components.Schemas["ConnectorType"].Enum {
		if kind != connector.TypeAWSOrg && kind != connector.TypeDemo {
			inventory = append(inventory, kind)
		}
	}
	var covered []connector.Type
	matrices, err := benchmarks.Load()
	require.NoError(t, err)
	for _, tc := range changeCases {
		// The DNS and OCI collector PRs can land independently.
		if (tc.kind == "cloudflare" || tc.kind == "oci") && !tc.kind.Valid() {
			continue
		}
		covered = append(covered, tc.kind)
		if tc.benchmark == "" {
			continue
		}
		mapped := false
		for _, b := range matrices {
			if b.Family != benchmarks.FamilyCIS || b.ID != tc.benchmark || !slices.Contains(b.Providers, string(tc.provider)) {
				continue
			}
			for _, c := range b.Controls {
				if c.ID == tc.control && slices.Contains(c.CheckIDs, tc.check) {
					mapped = true
				}
			}
		}
		require.True(t, mapped, "%s %s must map to %s", tc.benchmark, tc.control, tc.check)
	}
	require.ElementsMatch(t, inventory, covered)
}
