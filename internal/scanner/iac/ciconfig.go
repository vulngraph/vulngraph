package iac

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

// CI pipeline rules over GitLab CI, Jenkins and CircleCI files. Each judges
// one line as written; a value built from a variable ($IMAGE) is unknown and
// raises nothing. Issues are keyed path:line so several hits in one file stay
// separate findings.
const (
	ruleCISecret       = "iac-ci-hardcoded-secret"
	ruleCIPipeToShell  = "iac-ci-pipe-to-shell"
	ruleCIUnpinnedImg  = "iac-ci-unpinned-image"
	ruleCIPrivileged   = "iac-ci-privileged-container"
	ruleCIInsecureTLS  = "iac-ci-tls-verification-disabled"
	maxCIConfigScanned = 1 << 20
)

// IsCIConfig reports whether a repository path is a pipeline definition by name.
func IsCIConfig(p string) bool {
	low := strings.ToLower(p)
	base := path.Base(low)
	switch {
	case base == ".gitlab-ci.yml", base == ".gitlab-ci.yaml", base == "jenkinsfile", strings.HasPrefix(base, "jenkinsfile."):
		return true
	case strings.HasSuffix(base, ".jenkinsfile"):
		return true
	case strings.HasPrefix(low, ".circleci/") || strings.Contains(low, "/.circleci/"):
		return base == "config.yml" || base == "config.yaml"
	}
	return false
}

var (
	ciImageRE      = regexp.MustCompile(`^\s*(?:-\s*)?image\s*:\s*["']?([^\s"'#]+)`)
	ciCircleImage  = regexp.MustCompile(`^\s*-\s*image\s*:\s*["']?([^\s"'#]+)`)
	ciJenkinsImage = regexp.MustCompile(`\bimage\s+['"]([^'"\s]+)['"]`)
	ciPrivileged   = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b|--privileged\b|\bargs\s+['"][^'"]*--privileged`)
)

// ScanCIConfig runs the pipeline rules over one file.
func ScanCIConfig(p, content string) []Issue {
	if len(content) > maxCIConfigScanned {
		return nil
	}
	var out []Issue
	add := func(rule, title, sev string, line int, detail, fix string) {
		out = append(out, Issue{RuleID: rule, Title: title, Severity: sev, Resource: p + ":" + strconv.Itoa(line),
			File: p, Line: line, Detail: detail, Fix: fix})
	}
	for _, h := range contentscan.ScanText(p, []byte(content)) {
		if h.Kind != contentscan.KindSecret {
			continue
		}
		add(ruleCISecret, "Pipeline file contains a hard-coded credential", SeverityCritical, h.Line,
			h.Title+" (fingerprint "+h.Fingerprint+")",
			"Revoke the credential, then supply it from the CI system's masked secret store.")
	}
	for i, raw := range strings.Split(content, "\n") {
		line := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if pipeToShell.MatchString(raw) {
			add(ruleCIPipeToShell, "Pipeline pipes a download straight into a shell", SeverityHigh, line,
				"A job step runs a script fetched over the network without verifying it",
				"Download the script, verify its checksum or signature, then run it.")
		}
		if insecureTLS.MatchString(raw) {
			add(ruleCIInsecureTLS, "Pipeline disables TLS certificate verification", SeverityMedium, line,
				"A job step downloads with certificate verification turned off",
				"Remove -k/--insecure/--no-check-certificate and trust the CA the server needs.")
		}
		if ciPrivileged.MatchString(raw) {
			add(ruleCIPrivileged, "Pipeline runs a privileged container", SeverityHigh, line,
				"A privileged job container can escape to the runner host, and a poisoned pipeline then owns the runner",
				"Use rootless builds (kaniko, buildah) instead of privileged docker-in-docker.")
		}
		for _, re := range []*regexp.Regexp{ciCircleImage, ciImageRE, ciJenkinsImage} {
			if m := re.FindStringSubmatch(raw); m != nil {
				if unpinnedImage(m[1], nil) {
					add(ruleCIUnpinnedImg, "Pipeline job image is not pinned to a version", SeverityLow, line,
						"image "+m[1]+" floats with whatever the registry tags latest, so a rebuild can run an unreviewed image",
						"Pin the image to a version tag, or better a digest (image@sha256:…).")
				}
				break
			}
		}
	}
	return out
}
