package azure

import (
	"context"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestResponseContractAzureInventoryRejectsMissingListAndIdentity(t *testing.T) {
	for _, service := range []struct {
		name, path string
		read       func(context.Context, azcore.TokenCredential, string, time.Time, *arm.ClientOptions) ([]asset.Asset, error)
	}{
		{"aks", "/subscriptions/sub/providers/Microsoft.ContainerService/managedClusters", collectAKS},
		{"databricks", "/subscriptions/sub/providers/Microsoft.Databricks/workspaces", collectDatabricks},
		{"waf", "/subscriptions/sub/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies", collectWAFPolicies},
	} {
		t.Run(service.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, body string
				invalid    bool
			}{
				{"valid_empty", `{"value":[]}`, false},
				{"missing_list", `{}`, true},
				{"null_list", `{"value":null}`, true},
				{"missing_identity", `{"value":[{}]}`, true},
				{"null_entry", `{"value":[null]}`, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					opts := readOnlyARM()
					opts.Transport = &fakeREST{responses: map[string]fakeResponse{service.path: {body: tc.body}}}
					opts.Retry = policy.RetryOptions{MaxRetries: -1}
					_, err := service.read(t.Context(), fakeCred{}, "sub", time.Now(), opts)
					if tc.invalid {
						require.Error(t, err, "unobserved inventory must not authorize a completeness claim")
					} else {
						require.NoError(t, err)
					}
				})
			}
		})
	}
}

func TestResponseContractAzureMalformedMFAReportStaysUnknown(t *testing.T) {
	for _, body := range []string{`{}`, `null`, `{"value":null}`, `{"value":[null]}`, `{"value":[{}]}`} {
		t.Run(body, func(t *testing.T) {
			g, _ := fakeGraph(map[string]fakeResponse{
				"/v1.0/users": {body: `{"value":[]}`},
				"/v1.0/reports/authenticationMethods/userRegistrationDetails": {body: body},
			})
			facts := collectEntra(t.Context(), g, newSettingsAsset())
			require.NotContains(t, mfaSettings(facts), "mfa_not_capable_member_count", "malformed MFA report is not zero users without MFA")
		})
	}
}
