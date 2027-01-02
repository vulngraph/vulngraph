// Package pkgversion checks whether a package version can be matched exactly.
package pkgversion

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	fullSemver = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.+-]+)?$`)
	wildcard   = regexp.MustCompile(`(?i)(?:^|\.)x(?:$|[.+-])`)
)

// Decode unescapes a PURL version without treating '+' as a space.
func Decode(version string) (string, error) { return url.PathUnescape(version) }

// IsExact refuses constraints and non-version references, without rejecting
// distribution versions containing a tilde or plus in their interior.
func IsExact(ecosystem, version string) bool {
	if version == "" || strings.IndexFunc(version, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(version, "^<>=*|,[]()") || wildcard.MatchString(version) {
		return false
	}
	lower := strings.ToLower(version)
	for _, prefix := range []string{"~", "workspace:", "file:", "link:", "git+", "http://", "https://", "github:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	if lower == "latest" || lower == "next" || lower == "canary" {
		return false
	}
	switch strings.ToLower(ecosystem) {
	case "npm", "go", "crates.io", "rubygems":
		return fullSemver.MatchString(version)
	case "pypi", "maven", "nuget", "packagist":
		return !strings.Contains(version, "~")
	}
	return true
}
