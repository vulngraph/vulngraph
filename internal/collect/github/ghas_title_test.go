package github

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func trivyAlert(ruleName, ruleID, description, message, level string) codeScanAlert {
	var a codeScanAlert
	a.Rule.Name, a.Rule.ID, a.Rule.Description = ruleName, ruleID, description
	a.Rule.Severity, a.Rule.SecuritySeverityLevel = "warning", level
	a.MostRecentInstance.Message.Text = message
	a.Tool.Name = "Trivy"
	return a
}

// A Trivy package alert's rule name is its category; the finding is titled by
// the CVE and the package, and its severity follows security_severity_level.
func TestCodeScanFinding_TrivyPackageAlertTitledByCVEAndPackage(t *testing.T) {
	msg := "Package: requests\nInstalled Version: 2.25.0\nVulnerability CVE-2026-0001\nSeverity: HIGH\nFixed Version: 2.32.0"
	f := codeScanFinding(repo{FullName: "acme/api", Name: "api"},
		trivyAlert("LanguageSpecificPackageVulnerability", "CVE-2026-0001", "requests: header leak", msg, "high"), time.Now())
	require.Equal(t, "CVE-2026-0001 in requests", f.Title)
	require.Equal(t, finding.SeverityHigh, f.Severity, "security_severity_level, not the rule's warning")
	require.Equal(t, "CVE-2026-0001", f.CheckID)
}

func TestCodeScanTitle(t *testing.T) {
	for _, tc := range []struct {
		name string
		a    codeScanAlert
		want string
	}{
		{"go stdlib", trivyAlert("LanguageSpecificPackageVulnerability", "CVE-2025-0000", "net/http: request smuggling", "Package: stdlib\nInstalled Version: v1.22.1\nVulnerability CVE-2025-0000\nSeverity: HIGH\nFixed Version: 1.22.12", "high"), "CVE-2025-0000 in stdlib"},
		{"os package", trivyAlert("OsPackageVulnerability", "CVE-2026-0002", "", "Package: libssl3\nInstalled Version: 3.0.2", ""), "CVE-2026-0002 in libssl3"},
		{"no package in the message", trivyAlert("LanguageSpecificPackageVulnerability", "CVE-2026-0003", "lodash: prototype pollution", "", ""), "lodash: prototype pollution"},
		{"nothing but the id", trivyAlert("LanguageSpecificPackageVulnerability", "CVE-2026-0004", "", "", ""), "CVE-2026-0004"},
		{"a real rule name stays", trivyAlert("SQL injection", "js/sql-injection", "Database query built from user-controlled sources", "Package: x", ""), "SQL injection"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, codeScanTitle(tc.a))
		})
	}
}
