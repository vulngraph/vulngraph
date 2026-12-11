package azure

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// Microsoft Defender for Cloud security alerts become threat findings (source
// "azure_defender"), the Azure counterpart of GuardDuty and SCC. The read is
// Microsoft.Security/alerts/read, which the Reader role already grants.

// DefenderSource is the finding source for Defender for Cloud alerts.
const DefenderSource = "azure_defender"

// defenderAlertsPath lists every alert in the subscription, all locations and
// all states. listAll fails the whole read on any page error, so a returned
// list is complete.
const defenderAlertsPath = "/subscriptions/%s/providers/Microsoft.Security/alerts?api-version=2022-01-01"

// defenderMaxAge drops alerts generated longer ago than Defender keeps them
// (90 days), so a stale cached page cannot reopen an expired alert.
const defenderMaxAge = 90 * 24 * time.Hour

type defenderAlert struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		AlertType           string   `json:"alertType"`
		AlertDisplayName    string   `json:"alertDisplayName"`
		Description         string   `json:"description"`
		Severity            string   `json:"severity"`
		Status              string   `json:"status"`
		Intent              string   `json:"intent"`
		CompromisedEntity   string   `json:"compromisedEntity"`
		ProductName         string   `json:"productName"`
		AlertURI            string   `json:"alertUri"`
		TimeGeneratedUtc    string   `json:"timeGeneratedUtc"`
		RemediationSteps    []string `json:"remediationSteps"`
		IsIncident          bool     `json:"isIncident"`
		ResourceIdentifiers []struct {
			Type            string `json:"type"`
			AzureResourceID string `json:"azureResourceId"`
		} `json:"resourceIdentifiers"`
	} `json:"properties"`
}

// defenderAlerts is what one complete alert listing yields: open alerts as
// threat findings and dismissed or resolved alerts as closures.
type defenderAlerts struct {
	Findings []finding.Finding
	Closures []collect.FindingClosure
}

// collectDefenderAlerts reads and maps the subscription's alerts. Any read
// error returns no findings and no closures: a partial listing proves nothing
// about the alerts it did not return.
func collectDefenderAlerts(ctx context.Context, armc *restClient, subscriptionID string, inventory []asset.Asset, now time.Time) (defenderAlerts, error) {
	if armc == nil {
		return defenderAlerts{}, fmt.Errorf("collectDefenderAlerts: no ARM client")
	}
	alerts, err := listAll[defenderAlert](ctx, armc, fmt.Sprintf(defenderAlertsPath, subscriptionID), nil)
	if err != nil {
		return defenderAlerts{}, fmt.Errorf("collectDefenderAlerts: %w", err)
	}
	return mapDefenderAlerts(alerts, inventory, now), nil
}

// mapDefenderAlerts collapses alerts to one finding per (resource, alert type),
// like GuardDuty: the most severe open alert represents it, with a count. An
// alert whose status is Dismissed or Resolved becomes a closure for that id,
// which the sync worker applies only when no open alert re-emitted the id.
// An alert in any other status (or none) stays open: an unknown state is not
// a closed one.
func mapDefenderAlerts(alerts []defenderAlert, inventory []asset.Asset, now time.Time) defenderAlerts {
	byLower := make(map[string]asset.Asset, len(inventory))
	for _, a := range inventory {
		byLower[strings.ToLower(a.ID)] = a
	}
	grouped := map[string]*finding.Finding{}
	counts := map[string]int{}
	var order []string
	closed := map[string]collect.FindingClosure{}
	var closedOrder []string
	for _, a := range alerts {
		if t, err := time.Parse(time.RFC3339Nano, a.Properties.TimeGeneratedUtc); err == nil && t.Before(now.Add(-defenderMaxAge)) {
			continue
		}
		f := mapDefenderAlert(a, byLower, now)
		if c, ok := defenderClosure(f.ID, a.Properties.Status); ok {
			if _, dup := closed[f.ID]; !dup {
				closed[f.ID] = c
				closedOrder = append(closedOrder, f.ID)
			}
			continue
		}
		counts[f.ID]++
		if g, ok := grouped[f.ID]; !ok {
			fc := f
			grouped[f.ID] = &fc
			order = append(order, f.ID)
		} else if severityRank(f.Severity) > severityRank(g.Severity) {
			*g = f
		}
	}
	var out defenderAlerts
	for _, id := range order {
		g := grouped[id]
		if n := counts[id]; n > 1 {
			g.Metadata["occurrences"] = strconv.Itoa(n)
			g.Title = fmt.Sprintf("%s (×%d)", g.Title, n)
		}
		out.Findings = append(out.Findings, *g)
	}
	for _, id := range closedOrder {
		if _, open := grouped[id]; !open {
			out.Closures = append(out.Closures, closed[id])
		}
	}
	return out
}

func mapDefenderAlert(a defenderAlert, inventory map[string]asset.Asset, now time.Time) finding.Finding {
	p := a.Properties
	resourceID, resourceType, resourceName := defenderResource(a, inventory)
	// The id hashes the alert's own ARM id lower-cased, never resourceID: that
	// is the inventory's spelling when the asset is collected and the raw
	// spelling when it is not, and ARM ids differ in case between APIs, so the
	// id would change as the asset came and went.
	id := dbutil.DeterministicID(DefenderSource, strings.ToLower(alertResourceID(a)), p.AlertType)
	if resourceID == "" {
		id = dbutil.DeterministicID(DefenderSource+"_alert", strings.ToLower(a.ID))
	}
	meta := map[string]string{"defender_alert_id": a.ID, "defender_status": p.Status}
	for k, v := range map[string]string{
		"defender_severity": p.Severity, "defender_intent": p.Intent, "defender_product": p.ProductName,
		"defender_alert_uri": p.AlertURI, "compromised_entity": p.CompromisedEntity,
	} {
		if v != "" {
			meta[k] = v
		}
	}
	if p.IsIncident {
		meta["defender_incident"] = "true"
	}
	remediation := strings.Join(p.RemediationSteps, "\n")
	if remediation == "" {
		remediation = "Investigate the Defender for Cloud alert and contain the affected resource per your IR runbook."
	}
	title := p.AlertDisplayName
	if title == "" {
		title = p.AlertType
	}
	return finding.Finding{
		ID:           id,
		Source:       DefenderSource,
		Type:         "threat",
		Severity:     defenderSeverity(p.Severity),
		Title:        title,
		Description:  p.Description,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		ResourceName: resourceName,
		Region:       alertLocation(a.ID),
		CheckID:      p.AlertType,
		Remediation:  remediation,
		DetectedAt:   now,
		Metadata:     meta,
	}
}

// defenderClosure maps a closed alert status to a closure. Dismissed is a
// person's triage decision; Resolved says the alert needs no more attention,
// not that the threat was remediated, so neither is ReasonFixed.
func defenderClosure(id, status string) (collect.FindingClosure, bool) {
	c := collect.FindingClosure{ID: id, Source: DefenderSource}
	switch strings.ToLower(status) {
	case "dismissed":
		c.Reason, c.Note = finding.ReasonManual, "dismissed in Defender for Cloud"
	case "resolved":
		c.Reason, c.Note = finding.ReasonProviderClosed, "resolved in Defender for Cloud"
	default:
		return collect.FindingClosure{}, false
	}
	return c, true
}

// defenderSeverity maps Defender's four levels. A level outside them is
// medium, never informational: an unknown severity is not a mild one.
func defenderSeverity(s string) finding.Severity {
	switch strings.ToLower(s) {
	case "high":
		return finding.SeverityHigh
	case "medium":
		return finding.SeverityMedium
	case "low":
		return finding.SeverityLow
	case "informational":
		return finding.SeverityInfo
	}
	return finding.SeverityMedium
}

func severityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 5
	case finding.SeverityHigh:
		return 4
	case finding.SeverityMedium:
		return 3
	case finding.SeverityLow:
		return 2
	case finding.SeverityInfo:
		return 1
	}
	return 0
}

// defenderResourceTypes maps an ARM resource type to the asset type the Azure
// collectors use for it.
var defenderResourceTypes = map[string]string{
	"microsoft.compute/virtualmachines":          "azure_vm",
	"microsoft.compute/disks":                    "azure_disk",
	"microsoft.containerservice/managedclusters": "azure_aks_cluster",
	"microsoft.storage/storageaccounts":          "azure_storage_account",
	"microsoft.sql/servers":                      "azure_sql_server",
	"microsoft.sql/servers/databases":            "azure_sql_database",
	"microsoft.web/sites":                        "azure_webapp",
	"microsoft.keyvault/vaults":                  keyVaultType,
	"microsoft.network/publicipaddresses":        "azure_public_ip",
	"microsoft.databricks/workspaces":            "azure_databricks_workspace",
}

// defenderResource is the resource the alert names: the first AzureResource
// identifier. ARM ids are case-insensitive and Defender does not keep the
// case the resource provider returns, so the id is matched to this sweep's
// inventory case-insensitively and the collected id is used when it is there.
// Otherwise the id is kept as Defender sent it with the type its ARM path
// names, so the finding stays distinct and joins once the resource is
// collected. An alert with no resource identifier has no resource.
// alertResourceID is the ARM id of the resource the alert names, as Defender
// spelled it; "" when it names none.
func alertResourceID(a defenderAlert) string {
	for _, r := range a.Properties.ResourceIdentifiers {
		if strings.EqualFold(r.Type, "AzureResource") && r.AzureResourceID != "" {
			return r.AzureResourceID
		}
	}
	return ""
}

func defenderResource(a defenderAlert, inventory map[string]asset.Asset) (id, typ, name string) {
	raw := alertResourceID(a)
	if raw == "" {
		return "", "", ""
	}
	if hit, ok := inventory[strings.ToLower(raw)]; ok {
		return hit.ID, hit.Type, hit.Name
	}
	armType, last := armResourceType(raw)
	if armType == "" {
		if strings.Count(strings.Trim(raw, "/"), "/") == 1 && strings.HasPrefix(strings.ToLower(raw), "/subscriptions/") {
			return raw, "azure_subscription", last
		}
		return raw, "", last
	}
	if t, ok := defenderResourceTypes[armType]; ok {
		return raw, t, last
	}
	return raw, armType, last
}

// armResourceType is the lower-cased "<namespace>/<type>[/<child>]" of an ARM
// id and its last name segment; "" when the id names no provider resource.
func armResourceType(id string) (string, string) {
	parts := strings.Split(strings.Trim(id, "/"), "/")
	for i, p := range parts {
		if !strings.EqualFold(p, "providers") || i+2 >= len(parts) {
			continue
		}
		rest := parts[i+1:]
		typ := []string{strings.ToLower(rest[0])}
		for j := 1; j < len(rest); j += 2 {
			typ = append(typ, strings.ToLower(rest[j]))
		}
		return strings.Join(typ, "/"), parts[len(parts)-1]
	}
	return "", parts[len(parts)-1]
}

// alertLocation is the Defender location in an alert id
// (".../Microsoft.Security/locations/<loc>/alerts/<name>"), "" when absent.
func alertLocation(id string) string {
	parts := strings.Split(strings.Trim(id, "/"), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "locations") {
			return parts[i+1]
		}
	}
	return ""
}

// defenderUnreadCheckID names the coverage finding a failed alert read opens.
const defenderUnreadCheckID = "azure-defender-alerts-unread"

// defenderUnreadFinding says the subscription's Defender for Cloud alerts
// could not be read this sweep: no alert was imported and none closed, so an
// empty threat list for it is not evidence there are none.
func defenderUnreadFinding(subscriptionID string, err error, now time.Time) finding.Finding {
	reason := "status " + strconv.Itoa(statusCode(err))
	if code := errorCode(err); code != "" {
		reason += " " + code
	}
	if statusCode(err) == 0 {
		reason = err.Error()
	}
	id := "/subscriptions/" + subscriptionID
	return finding.Finding{
		ID:       dbutil.DeterministicID(defenderUnreadCheckID, id),
		Source:   DefenderSource,
		Type:     "coverage",
		Severity: finding.SeverityMedium,
		Title:    fmt.Sprintf("Defender for Cloud alerts of subscription %s could not be read", subscriptionID),
		Description: "The Microsoft.Security alerts listing failed this sweep, so no Defender for Cloud alert of this " +
			"subscription was imported or closed. A subscription with no threat findings is not one with no alerts.\n\nReason: " + reason,
		Remediation: "Grant the connector's principal Reader (or Security Reader) on the subscription, and check the " +
			"subscription has fewer alerts than one sweep reads.",
		ResourceType: "azure_subscription",
		ResourceID:   id,
		ResourceName: subscriptionID,
		Region:       "global",
		CheckID:      defenderUnreadCheckID,
		DetectedAt:   now,
		Metadata:     map[string]string{"defender_read_error": reason},
	}
}

// defenderUnreadClosure closes the coverage finding once a read succeeds.
func defenderUnreadClosure(subscriptionID string) collect.FindingClosure {
	return collect.FindingClosure{
		ID: dbutil.DeterministicID(defenderUnreadCheckID, "/subscriptions/"+subscriptionID), Source: DefenderSource,
		Reason: finding.ReasonFixed, Note: "Defender for Cloud alerts read again",
	}
}
