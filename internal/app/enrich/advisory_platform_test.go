package enrich

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

const nextPurl = "pkg:npm/next@16.2.6"

func nextAdvisory(title, description string, sev finding.Severity) finding.Finding {
	return finding.Finding{Source: "supply_chain", Type: "vulnerable_dependency", ResourceType: "package",
		ResourceID: nextPurl, CheckID: "CVE-2026-0001", Severity: sev, Title: title, Description: description,
		Metadata: map[string]string{"origin": "container_image"}}
}

func TestAdvisoryPlatform(t *testing.T) {
	for _, tc := range []struct {
		name, title, description, want string
	}{
		{"windows-hosted servers", "Next.js: Unauthenticated Remote Code Execution on windows-hosted servers",
			"remote code execution when the server is hosted on machines using a Windows filesystem", "Windows"},
		{"windows filesystem in the details", "Path traversal in static file serving",
			"Only servers using a Windows filesystem are affected.", "Windows"},
		{"only on macOS", "Symlink escape", "The bug is reachable only on macOS.", "macOS"},
		{"no platform", "Prototype pollution in parser", "Any server is affected.", ""},
		{"a bare mention is not a limit", "Path handling differs", "Windows paths are normalised before the check.", ""},
		{"another platform named too", "RCE on Windows servers", "Linux hosts are affected through the same path.", ""},
		{"two limits", "Bug on Windows hosts", "It also reproduces only on macOS.", ""},
		// An exclusion says the advisory applies elsewhere, never only there.
		{"non-Windows hosts", "SymbolicLink extraction escapes the extraction directory on non-Windows hosts", "", ""},
		{"non Windows systems", "Path traversal on non Windows systems", "", ""},
		{"except on Windows", "Arbitrary file write", "Every platform is affected except on Windows hosts.", ""},
		{"except Windows", "Arbitrary file write on Windows servers", "All platforms except Windows.", ""},
		{"other than Windows", "Symlink escape", "Affects systems other than Windows machines.", ""},
		{"Windows systems are not affected", "Symlink escape", "Windows systems are not affected.", ""},
		{"Windows hosts aren't affected", "Symlink escape on Windows hosts", "Windows hosts aren't affected.", ""},
		{"Windows-based servers are unaffected", "Symlink escape", "Windows-based servers are unaffected.", ""},
		{"on Windows it is not exploitable", "Symlink escape", "On Windows, it is not exploitable.", ""},
		{"does not affect Windows", "Symlink escape", "This does not affect Windows hosts.", ""},
		{"not affected on Windows", "Symlink escape", "Deployments are not affected on Windows servers.", ""},
		{"non-macOS", "Symlink escape", "Reachable only on non-macOS hosts; macOS-specific code is safe.", ""},
		{"does not occur on Windows", "Path traversal that does not occur on Windows hosts", "", ""},
		{"except when running on Windows", "Arbitrary file write, except when running on Windows", "", ""},
		{"unless the server runs on Windows", "RCE unless the server runs on Windows", "", ""},
		{"cannot be exploited on Windows", "Symlink escape", "It cannot be exploited on Windows.", ""},
		{"Windows hosts are safe", "Symlink escape on Windows hosts", "Windows hosts are safe.", ""},
		{"not Windows servers", "Symlink escape", "Affects systems that are not Windows servers.", ""},
		{"Windows hosts excluded", "Symlink escape on Windows hosts", "All platforms (Windows hosts excluded).", ""},
		{"Windows is immune", "RCE on Windows servers", "Windows is immune to this.", ""},
		{"never on Windows", "Symlink escape", "This never happens on Windows hosts.", ""},
		{"exclusion hard-wrapped before the mention", "Symlink escape", "This issue does not affect\nWindows hosts.", ""},
		{"exclusion hard-wrapped after the mention", "Symlink escape on Windows hosts", "Windows hosts running the default\nconfiguration are not affected.", ""},
		{"exclusion far from the mention in one sentence", "Symlink escape",
			"Windows-hosted servers running the default X configuration are not affected.", ""},
		{"a Windows limit beside an unrelated negation", "RCE on windows-hosted servers", "The default configuration is not affected.", "Windows"},
		{"windows fact after a positive limit", "Path traversal on Windows servers", "On Windows, the separator check is skipped.", "Windows"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, advisoryPlatform(nextAdvisory(tc.title, tc.description, finding.SeverityCritical)))
		})
	}
	vm := finding.Finding{Source: "vm_vuln", Title: "RCE on windows-hosted servers"}
	require.Empty(t, advisoryPlatform(vm), "only a supply-chain package finding is gated")
}

// Next.js's Windows-only RCE was graded critical, elevated on exposure, on
// Linux container images. No producer records the operating system of what
// runs a package, so it reads unknown: a blank class saying so, and its
// critical scored as medium. Never routine, never critical.
func TestPlatformLimitedAdvisoryReadsUnknown(t *testing.T) {
	f := nextAdvisory("Next.js: Unauthenticated Remote Code Execution on windows-hosted servers",
		"upgrade immediately if your server is hosted on Windows", finding.SeverityCritical)
	exposed := fakeSupplyChainReach{anyDeployed: true, anyExposed: true}

	class, reason := assessMustFix(context.Background(), f, asset.Asset{}, fakeReach{hops: 1, ok: true}, nil, exposed, nil, nil, time.Now())
	require.Empty(t, class)
	require.Equal(t, platformUnknownReason("Windows"), reason)
	require.True(t, strings.HasPrefix(reason, "unknown: "))
	require.NotContains(t, strings.ToLower(reason), "internet")

	factor, ok, err := BaseSeverity{}.Evaluate(context.Background(), f)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 18, factor.Points, "scored as medium, not critical")
	require.Contains(t, factor.Detail, "critical only on Windows hosts")

	// A known-exploited one keeps its KEV path and its severity.
	kev := f
	kev.KnownExploited = true
	class, _ = assessMustFix(context.Background(), kev, asset.Asset{}, fakeReach{hops: 1, ok: true}, nil, exposed, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)
	factor, _, _ = BaseSeverity{}.Evaluate(context.Background(), kev)
	require.Equal(t, 40, factor.Points)

	// An advisory stating no platform is unchanged.
	plain := nextAdvisory("Next.js: Unauthenticated Remote Code Execution", "", finding.SeverityCritical)
	class, _ = assessMustFix(context.Background(), plain, asset.Asset{}, fakeReach{hops: 1, ok: true}, nil, exposed, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)
	factor, _, _ = BaseSeverity{}.Evaluate(context.Background(), plain)
	require.Equal(t, 40, factor.Points)
	require.Equal(t, "critical", factor.Detail)
}

// node-tar's "escapes the extraction directory on non-Windows hosts" affects
// Linux. With no other platform word it was capped to medium as Windows-only.
func TestNonWindowsAdvisoryKeepsItsSeverity(t *testing.T) {
	f := nextAdvisory("SymbolicLink extraction escapes the extraction directory on non-Windows hosts", "", finding.SeverityHigh)
	sev, _, capped := platformLimitedSeverity(f)
	require.False(t, capped)
	require.Equal(t, finding.SeverityHigh, sev)
	class, reason := assessMustFix(context.Background(), f, asset.Asset{}, fakeReach{hops: 1, ok: true}, nil,
		fakeSupplyChainReach{anyDeployed: true, anyExposed: true}, nil, nil, time.Now())
	require.Equal(t, MustFixElevated, class)
	require.NotEqual(t, platformUnknownReason("Windows"), reason)
}

// "tzdata - new timezone database" (severity info, DLA-4792-1) was elevated
// as a "vulnerable package deployed to a workload with a modeled internet
// path". An informational notice is not a vulnerability: routine, saying why.
func TestInformationalAdvisoryIsNotElevatedOnExposure(t *testing.T) {
	tz := func(sev finding.Severity, meta map[string]string) finding.Finding {
		return finding.Finding{Source: "supply_chain", Type: "vulnerable_dependency", ResourceType: "package",
			ResourceID: "pkg:deb/debian/tzdata@2024a-0+deb12u1", CheckID: "DLA-4792-1", Severity: sev,
			Title: "tzdata - new timezone database", Metadata: meta}
	}
	exposed := fakeSupplyChainReach{anyDeployed: true, anyExposed: true}
	assess := func(f finding.Finding) (string, string) {
		return assessMustFix(context.Background(), f, asset.Asset{}, nil, nil, exposed, nil, nil, time.Now())
	}

	class, reason := assess(tz(finding.SeverityInfo, map[string]string{finding.DataNoticeKey: "timezone database update"}))
	require.Equal(t, MustFixRoutine, class)
	require.Contains(t, reason, "timezone database update notice, not a vulnerability")

	class, reason = assess(tz(finding.SeverityInfo, nil))
	require.Equal(t, MustFixRoutine, class)
	require.Contains(t, reason, "informational (severity info)")

	class, _ = assess(tz(finding.SeverityLow, nil))
	require.Equal(t, MustFixElevated, class, "a low-severity CVE is still elevated on exposure")

	kev := tz(finding.SeverityInfo, nil)
	kev.KnownExploited = true
	class, _ = assess(kev)
	require.Equal(t, MustFixElevated, class, "a known-exploited advisory is never downrated")

	// Not a package advisory: an info-severity CSPM finding is untouched.
	_, ok := informationalAdvisory(finding.Finding{Source: "cspm", Severity: finding.SeverityInfo})
	require.False(t, ok)
}
