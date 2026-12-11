package azure

import (
	"context"
	_ "embed"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

const alertsPath = "/subscriptions/sub-1/providers/Microsoft.Security/alerts"

// Recorded Defender for Cloud alert listing, two pages (api-version 2022-01-01).
var (
	//go:embed testdata/defender_alerts_page1.json
	alertsPage1 string
	//go:embed testdata/defender_alerts_page2.json
	alertsPage2 string
)

func alertInventory() []asset.Asset {
	return []asset.Asset{
		{ID: "/subscriptions/sub-1/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm-web-1", Name: "vm-web-1", Type: "azure_vm"},
		{ID: "/subscriptions/sub-1/resourceGroups/rg-aks/providers/Microsoft.ContainerService/managedClusters/aks-prod", Name: "aks-prod", Type: "azure_aks_cluster"},
		{ID: "/subscriptions/sub-1/resourceGroups/rg-data/providers/Microsoft.Storage/storageAccounts/stdata", Name: "stdata", Type: "azure_storage_account"},
	}
}

func TestCollectDefenderAlerts_RecordedListing(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	armc := fakeARM(t, map[string]fakeResponse{
		alertsPath + "?api-version=2022-01-01":                    {body: alertsPage1},
		alertsPath + "?api-version=2022-01-01&$skipToken=page2":   {body: alertsPage2},
		alertsPath + "?api-version=2022-01-01&%24skipToken=page2": {body: alertsPage2},
	})
	got, err := collectDefenderAlerts(context.Background(), armc, "sub-1", alertInventory(), now)
	require.NoError(t, err)

	byCheck := map[string]finding.Finding{}
	for _, f := range got.Findings {
		require.Equal(t, DefenderSource, f.Source)
		require.Equal(t, "threat", f.Type)
		byCheck[f.CheckID] = f
	}
	require.Len(t, got.Findings, 3, "two VM alerts of one type collapse; the old one and closed ones are not open findings")

	vm := byCheck["VM_SuspiciousCommandLine"]
	require.Equal(t, alertInventory()[0].ID, vm.ResourceID, "a lower-cased ARM id joins the collected asset's own id")
	require.Equal(t, "azure_vm", vm.ResourceType)
	require.Equal(t, finding.SeverityHigh, vm.Severity, "the most severe alert represents the group")
	require.Equal(t, "2", vm.Metadata["occurrences"])
	require.Equal(t, "westeurope", vm.Region)
	require.Contains(t, vm.Remediation, "Review the process tree.")
	require.Equal(t, "vm-web-1", vm.Metadata["compromised_entity"])

	aks := byCheck["K8S_PrivilegedContainer"]
	require.Equal(t, "azure_aks_cluster", aks.ResourceType)
	require.Equal(t, finding.SeverityLow, aks.Severity)

	sim := byCheck["SIMULATED_Alert"]
	require.Empty(t, sim.ResourceID, "an alert with no resource identifier names no resource")
	require.Equal(t, finding.SeverityMedium, sim.Severity, "an unknown severity is not read as mild")

	require.Len(t, got.Closures, 2)
	reasons := map[finding.ResolutionReason]string{}
	for _, c := range got.Closures {
		require.Equal(t, DefenderSource, c.Source)
		reasons[c.Reason] = c.Note
	}
	require.Equal(t, "dismissed in Defender for Cloud", reasons[finding.ReasonManual])
	require.Equal(t, "resolved in Defender for Cloud", reasons[finding.ReasonProviderClosed])
}

// A failed page fails the read: no open findings, and above all no closures.
func TestCollectDefenderAlerts_PartialReadClosesNothing(t *testing.T) {
	armc := fakeARM(t, map[string]fakeResponse{
		alertsPath + "?api-version=2022-01-01": {body: alertsPage1},
		alertsPath:                             {status: http.StatusForbidden, body: `{"error":{"code":"AuthorizationFailed","message":"no"}}`},
	})
	got, err := collectDefenderAlerts(context.Background(), armc, "sub-1", alertInventory(), time.Now())
	require.Error(t, err)
	require.Empty(t, got.Findings)
	require.Empty(t, got.Closures)

	_, err = collectDefenderAlerts(context.Background(), nil, "sub-1", nil, time.Now())
	require.Error(t, err)
}

// A dismissed alert does not close an id an open alert of the same resource
// and type still emits.
func TestMapDefenderAlerts_OpenAlertWinsOverClosure(t *testing.T) {
	mk := func(name, status string) defenderAlert {
		var a defenderAlert
		a.ID = "/subscriptions/sub-1/providers/Microsoft.Security/locations/westeurope/alerts/" + name
		a.Properties.AlertType = "VM_X"
		a.Properties.Status = status
		a.Properties.Severity = "High"
		a.Properties.ResourceIdentifiers = append(a.Properties.ResourceIdentifiers, struct {
			Type            string `json:"type"`
			AzureResourceID string `json:"azureResourceId"`
		}{"AzureResource", alertInventory()[0].ID})
		return a
	}
	got := mapDefenderAlerts([]defenderAlert{mk("a", "Dismissed"), mk("b", "Active"), mk("c", "Unknown")}, alertInventory(), time.Now())
	require.Len(t, got.Findings, 1)
	require.Equal(t, "2", got.Findings[0].Metadata["occurrences"], "an unrecognised status stays open")
	require.Empty(t, got.Closures)
}

func TestDefenderResource(t *testing.T) {
	for _, tc := range []struct {
		raw, wantType string
	}{
		{"/subscriptions/s/resourceGroups/r/providers/Microsoft.Sql/servers/s1/databases/d1", "azure_sql_database"},
		{"/subscriptions/s/resourceGroups/r/providers/Microsoft.Web/sites/app", "azure_webapp"},
		{"/subscriptions/s/resourceGroups/r/providers/Microsoft.KeyVault/vaults/kv", keyVaultType},
		{"/subscriptions/s/resourceGroups/r/providers/Microsoft.HybridCompute/machines/m1", "microsoft.hybridcompute/machines"},
		{"/subscriptions/s", "azure_subscription"},
	} {
		var a defenderAlert
		a.Properties.ResourceIdentifiers = append(a.Properties.ResourceIdentifiers, struct {
			Type            string `json:"type"`
			AzureResourceID string `json:"azureResourceId"`
		}{"AzureResource", tc.raw})
		id, typ, _ := defenderResource(a, nil)
		require.Equal(t, tc.raw, id)
		require.Equal(t, tc.wantType, typ, tc.raw)
	}
}

func TestDefenderAlertsFamilyIsAFindingListing(t *testing.T) {
	var r collect.Result
	r.MarkComplete("sub-1/"+collect.DefenderAlertsFamily, []string{collect.DefenderAlertType}, 0)
	require.Len(t, r.CompletedEnumerations, 1, "an empty complete listing is still a claim")
}

// The finding id does not depend on whether the asset is in this sweep's
// inventory, nor on how Defender cased the ARM id: it would otherwise move
// whenever the asset came or went, reopening the alert under a new id.
func TestMapDefenderAlert_IDIsStable(t *testing.T) {
	alert := func(raw string) defenderAlert {
		var a defenderAlert
		a.ID = "/subscriptions/sub-1/providers/Microsoft.Security/locations/westeurope/alerts/x"
		a.Properties.AlertType = "VM_X"
		a.Properties.ResourceIdentifiers = append(a.Properties.ResourceIdentifiers, struct {
			Type            string `json:"type"`
			AzureResourceID string `json:"azureResourceId"`
		}{"AzureResource", raw})
		return a
	}
	inv := map[string]asset.Asset{}
	for _, a := range alertInventory() {
		inv[strings.ToLower(a.ID)] = a
	}
	raw := alertInventory()[0].ID
	now := time.Now()
	joined := mapDefenderAlert(alert(strings.ToLower(raw)), inv, now)
	require.Equal(t, raw, joined.ResourceID, "joined to the inventory's own id")
	for _, f := range []finding.Finding{
		mapDefenderAlert(alert(raw), nil, now),
		mapDefenderAlert(alert(strings.ToUpper(raw)), nil, now),
		mapDefenderAlert(alert(raw), inv, now),
	} {
		require.Equal(t, joined.ID, f.ID)
	}
}

// A read that fails opens a coverage finding on the subscription, which the
// next successful read closes (same id, the collector's closure path).
func TestDefenderUnreadCoverage(t *testing.T) {
	armc := fakeARM(t, map[string]fakeResponse{
		alertsPath: {status: http.StatusForbidden, body: `{"error":{"code":"AuthorizationFailed","message":"no"}}`},
	})
	_, err := collectDefenderAlerts(context.Background(), armc, "sub-1", nil, time.Now())
	require.Error(t, err)
	f := defenderUnreadFinding("sub-1", err, time.Now())
	require.Equal(t, DefenderSource, f.Source)
	require.Equal(t, "coverage", f.Type, "never a threat: the listing reconcile closes threats only")
	require.Equal(t, "/subscriptions/sub-1", f.ResourceID)
	require.Contains(t, f.Description, "AuthorizationFailed")
	c := defenderUnreadClosure("sub-1")
	require.Equal(t, f.ID, c.ID)
	require.Equal(t, finding.ReasonFixed, c.Reason)
}
