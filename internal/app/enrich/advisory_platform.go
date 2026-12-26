package enrich

import (
	"regexp"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// advisoryPlatforms are the operating systems an advisory can limit itself
// to, each with the phrasing that states the limit ("on windows-hosted
// servers", "only on macOS") and the bare mention that, for any OTHER
// platform, says the advisory is not limited to one.
var advisoryPlatforms = []struct {
	name    string
	limited *regexp.Regexp
	mention *regexp.Regexp
}{
	{"Windows",
		regexp.MustCompile(`(?i)\b(?:on|only on|hosted on|running on)\s+(?:a\s+)?(?:microsoft\s+)?windows\b|\bwindows[- ](?:hosted|only|based|specific)\b|\bwindows\s+(?:filesystems?|file systems?|servers?|hosts?|machines?|systems?|environments?)\b`),
		regexp.MustCompile(`(?i)\bwindows\b`)},
	{"macOS",
		regexp.MustCompile(`(?i)\b(?:on|only on|running on)\s+macos\b|\bmacos[- ](?:only|specific)\b`),
		regexp.MustCompile(`(?i)\bmacos\b|\bmac os\b|\bos x\b`)},
	{"Linux", nil, regexp.MustCompile(`(?i)\blinux\b|\bunix\b|\bposix\b`)},
}

// advisoryPlatform names the one operating system a supply-chain package
// advisory says it applies to, from its title and description, or "" when it
// states none or names more than one. Next.js's GHSA-p293-qw3h-jr36 is an RCE
// "on windows-hosted servers": the same package in a Linux image is not
// exploitable by it.
func advisoryPlatform(f finding.Finding) string {
	if !isSupplyChainPackage(f) {
		return ""
	}
	text := f.Title + "\n" + f.Description
	found := ""
	for _, p := range advisoryPlatforms {
		if p.limited == nil || !p.limited.MatchString(text) {
			continue
		}
		if found != "" {
			return ""
		}
		found = p.name
	}
	if found == "" {
		return ""
	}
	for _, p := range advisoryPlatforms {
		if p.name != found && p.mention.MatchString(text) {
			return ""
		}
	}
	return found
}

// platformUnknownReason is the must-fix reason for a package advisory limited
// to one operating system: no producer records the operating system of what
// runs a package, so whether the advisory applies there is unknown. It is
// never routine (the host may be that platform) and never urgent on exposure
// alone (it may not be).
func platformUnknownReason(platform string) string {
	return "unknown: the advisory applies only to " + platform + " hosts, and the operating system of what runs this package is not recorded, so whether it is exploitable here is unmeasured"
}

// platformLimitedSeverity is the base severity a platform-limited advisory is
// scored at while the platform of what runs the package is unknown: at most
// medium, never its critical or high, which holds only on that platform.
func platformLimitedSeverity(f finding.Finding) (finding.Severity, string, bool) {
	platform := advisoryPlatform(f)
	if platform == "" || f.KnownExploited {
		return f.Severity, "", false
	}
	if f.Severity != finding.SeverityCritical && f.Severity != finding.SeverityHigh {
		return f.Severity, "", false
	}
	return finding.SeverityMedium, strings.ToLower(string(f.Severity)) + " only on " + platform +
		" hosts; the operating system of what runs this package is unknown, so scored as medium", true
}
