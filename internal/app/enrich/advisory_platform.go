package enrich

import (
	"regexp"
	"slices"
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
	if !isSupplyChainPackage(f) && !isSupplyChainImage(f) {
		return ""
	}
	text := f.Title + "\n\n" + f.Description
	found := ""
	for _, p := range advisoryPlatforms {
		if p.limited == nil || !p.limited.MatchString(text) || platformNegated(p.mention, text) {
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

// An exclusion names a platform to say the advisory does NOT apply there:
// "on non-Windows hosts", "unless the server runs on Windows", "Windows hosts
// are safe". "-" is a word boundary, so the limit patterns alone read
// "non-Windows hosts" as "Windows hosts", the inverse of the truth.
//
// Exclusions are phrased too many ways to enumerate, and a missed one caps a
// Linux-affecting advisory to medium, the costly error. So the test is broad:
// any exclusion word within platformExclusionWindow words of a mention, in the
// same sentence, is an exclusion. A false exclusion only keeps an advisory at
// its own severity. A sentence ends at [.!?;] and whitespace, or at a blank
// line: advisories hard-wrap mid-sentence, so a single newline is not an end,
// and the title is joined to the description by a blank line.
const platformExclusionWindow = 12

var (
	platformExclusionWord   = regexp.MustCompile(`(?i)^(?:not|never|cannot|except|excepting|unless|excluding|excluded|exclude[sd]?|safe|immune|unaffected|besides|outside|non|non-.*|.*n['’]t)$`)
	platformExclusionPhrase = regexp.MustCompile(`(?i)\b(?:other than|apart from)\b`)
	platformWord            = regexp.MustCompile(`[\p{L}\p{N}'’-]+`)
	sentenceBreak           = regexp.MustCompile(`[.!?;]\s|\n\s*\n`)
)

// platformNegated reports whether any mention of the platform in text is an
// exclusion, which says the advisory applies elsewhere: never a limit to it.
func platformNegated(mention *regexp.Regexp, text string) bool {
	for _, loc := range mention.FindAllStringIndex(text, -1) {
		start := 0
		for _, b := range sentenceBreak.FindAllStringIndex(text[:loc[0]], -1) {
			start = b[1]
		}
		end := len(text)
		if b := sentenceBreak.FindStringIndex(text[loc[1]:]); b != nil {
			end = loc[1] + b[0]
		}
		before := platformWord.FindAllString(text[start:loc[0]], -1)
		after := platformWord.FindAllString(text[loc[1]:end], platformExclusionWindow)
		window := append(before[max(0, len(before)-platformExclusionWindow):], after...)
		if slices.ContainsFunc(window, platformExclusionWord.MatchString) || platformExclusionPhrase.MatchString(strings.Join(window, " ")) {
			return true
		}
	}
	return false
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
	object := "what runs this package"
	if isSupplyChainImage(f) {
		object = "this image"
	}
	return finding.SeverityMedium, strings.ToLower(string(f.Severity)) + " only on " + platform +
		" hosts; the operating system of " + object + " is unknown, so scored as medium", true
}
