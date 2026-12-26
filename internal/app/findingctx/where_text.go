package findingctx

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// typeWords are the words of an asset type that are not plain lowercase
// English, as the frontend's labels.ts spells them.
var typeWords = map[string]string{
	"acm": "ACM", "api": "API", "aws": "AWS", "azure": "Azure", "cloudfront": "CloudFront",
	"cloudtrail": "CloudTrail", "dns": "DNS", "dynamodb": "DynamoDB", "ebs": "EBS", "ec2": "EC2",
	"ecr": "ECR", "ecs": "ECS", "eks": "EKS", "elasticache": "ElastiCache", "gce": "GCE", "gcp": "GCP",
	"gcs": "GCS", "gke": "GKE", "github": "GitHub", "iam": "IAM", "ip": "IP", "k8s": "Kubernetes",
	"kms": "KMS", "lambda": "Lambda", "oidc": "OIDC", "opensearch": "OpenSearch", "rds": "RDS",
	"s3": "S3", "secretsmanager": "Secrets Manager", "sns": "SNS", "sql": "SQL", "sqs": "SQS",
	"sso": "SSO", "vm": "VM", "vpc": "VPC", "repo": "repository", "cloudrun": "Cloud Run",
}

// typeNoun names an asset type in plain words: "iam_role" -> "IAM role".
func typeNoun(t string) string {
	if t == "" {
		return ""
	}
	words := strings.FieldsFunc(t, func(r rune) bool { return r == '_' || r == ' ' })
	for i, w := range words {
		if v, ok := typeWords[strings.ToLower(w)]; ok {
			words[i] = v
		} else {
			words[i] = strings.ToLower(w)
		}
	}
	return strings.Join(words, " ")
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// article prefixes a noun with "a" or "an" by its first letter, reading an
// all-caps acronym by its letter name (an IAM role, an S3 bucket, an EC2 instance).
func article(noun string) string {
	if noun == "" {
		return "it"
	}
	first := noun[0]
	acronym := len(noun) > 1 && (noun[1] >= 'A' && noun[1] <= 'Z' || noun[1] >= '0' && noun[1] <= '9')
	switch {
	case strings.ContainsRune("aeiouAEIOU", rune(first)):
		return "an " + noun
	case acronym && strings.ContainsRune("FHLMNRSX", rune(first)):
		return "an " + noun
	}
	return "a " + noun
}

func connectorWord(c string) string {
	switch c {
	case "aws":
		return "AWS "
	case "gcp":
		return "GCP "
	case "azure":
		return "Azure "
	case "":
		return ""
	}
	return typeNoun(c) + " "
}

// ecosystemNouns name a package by its ecosystem, keyed by OSV ecosystem and
// by purl type.
var ecosystemNouns = map[string]string{
	"pypi": "Python package", "npm": "npm package", "go": "Go module", "golang": "Go module",
	"maven": "Java package", "rubygems": "Ruby gem", "gem": "Ruby gem", "crates.io": "Rust crate",
	"cargo": "Rust crate", "nuget": ".NET package", "packagist": "PHP package", "composer": "PHP package",
	"debian": "Debian package", "deb": "Debian package", "ubuntu": "Ubuntu package", "alpine": "Alpine package",
	"apk": "Alpine package", "rpm": "RPM package", "pub": "Dart package", "hex": "Elixir package",
}

// distroPurlTypes are the purl types whose namespace is the distribution.
var distroPurlTypes = map[string]bool{"deb": true, "rpm": true, "apk": true}

// packageWhat names a package finding's package in plain words, e.g.
// "Python package brotlicffi 1.2.0.1".
func packageWhat(f finding.Finding) string {
	name, version := f.Metadata["package"], f.Metadata["version"]
	eco := strings.ToLower(f.Metadata["ecosystem"])
	if purl, ok := strings.CutPrefix(f.ResourceID, "pkg:"); ok {
		typ, rest, _ := strings.Cut(purl, "/")
		// A distro purl's namespace is its vendor ("pkg:deb/ubuntu/<name>"),
		// which names the ecosystem better than the type and is not part of
		// the package name. Other namespaces ("@scope", a Go module path, a
		// Maven group) are part of the name.
		if vendor, after, ok := strings.Cut(rest, "/"); ok && distroPurlTypes[typ] && ecosystemNouns[strings.ToLower(vendor)] != "" {
			rest = after
			typ = strings.ToLower(vendor)
		}
		if eco == "" {
			eco = typ
		}
		pName, pVersion, _ := strings.Cut(rest, "@")
		if name == "" {
			name = pName
		}
		if version == "" {
			version, _, _ = strings.Cut(pVersion, "?")
		}
	}
	if name == "" {
		name = resourceLabel(f)
	}
	noun, ok := ecosystemNouns[eco]
	if !ok {
		// "Debian:12" style ecosystems carry a release after the name.
		base, _, _ := strings.Cut(eco, ":")
		noun, ok = ecosystemNouns[base]
	}
	if !ok {
		noun = "Package"
		if eco != "" {
			noun = eco + " package"
		}
	}
	out := capitalize(noun) + " " + name
	if version != "" {
		out += " " + version
	}
	return out
}

// imageRepoName is a repository without its registry host:
// "<account>.dkr.ecr.<region>.amazonaws.com/team/api" -> "team/api".
func imageRepoName(repo string) string {
	host, rest, ok := strings.Cut(repo, "/")
	if ok && (strings.ContainsAny(host, ".:") || host == "localhost") {
		return rest
	}
	return repo
}

func imageLabel(im asset.InstalledImage) string {
	name := imageRepoName(im.Repository)
	if name == "" {
		name = im.ID
	}
	if im.Tag != "" {
		return name + ":" + im.Tag
	}
	return name
}

// imageRepoSummary names the image repositories and the range of their tags,
// e.g. "team/api 2.3.0–2.4.1", at most maxWhereLinks of them.
func imageRepoSummary(images []asset.InstalledImage) string {
	tags := map[string][]string{}
	var order []string
	for _, im := range images {
		name := imageRepoName(im.Repository)
		if name == "" {
			continue
		}
		if _, seen := tags[name]; !seen {
			order = append(order, name)
			tags[name] = nil
		}
		if im.Tag != "" && !slices.Contains(tags[name], im.Tag) {
			tags[name] = append(tags[name], im.Tag)
		}
	}
	parts := make([]string, 0, maxWhereLinks)
	for _, name := range order[:min(len(order), maxWhereLinks)] {
		ts := tags[name]
		sort.Slice(ts, func(i, j int) bool { return versionLess(ts[i], ts[j]) })
		switch len(ts) {
		case 0:
			parts = append(parts, name+" (by digest)")
		case 1:
			parts = append(parts, name+" "+ts[0])
		default:
			parts = append(parts, name+" "+ts[0]+"–"+ts[len(ts)-1])
		}
	}
	if extra := len(order) - len(parts); extra > 0 {
		parts = append(parts, fmt.Sprintf("%d more %s", extra, pluralWord(extra, "repository", "repositories")))
	}
	return strings.Join(parts, ", ")
}

// versionLess orders tags by their numeric parts, so 1.99 < 1.100.
func versionLess(a, b string) bool {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	if len(pa) != len(pb) {
		return len(pa) < len(pb)
	}
	return a < b
}

func versionParts(s string) []int {
	var out []int
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		n, err := strconv.Atoi(f)
		if err != nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

func imageRegions(images []asset.InstalledImage) []string {
	var out []string
	for _, im := range images {
		if im.Region != "" && !slices.Contains(out, im.Region) {
			out = append(out, im.Region)
		}
	}
	sort.Strings(out)
	return out
}

// listSome lists up to maxWhereLinks items and counts the rest.
func listSome(xs []string) string {
	shown := xs[:min(len(xs), maxWhereLinks)]
	out := strings.Join(shown, ", ")
	if rest := len(xs) - len(shown); rest > 0 {
		out += fmt.Sprintf(" and %d more", rest)
	}
	return out
}

// topTypes names the three most common reachable asset types with counts.
func topTypes(byType map[string]int) string {
	types := make([]string, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool {
		if byType[types[i]] != byType[types[j]] {
			return byType[types[i]] > byType[types[j]]
		}
		return types[i] < types[j]
	})
	parts := make([]string, 0, maxWhereLinks)
	for _, t := range types[:min(len(types), maxWhereLinks)] {
		noun := typeNoun(t)
		if byType[t] != 1 && !strings.HasSuffix(noun, "s") {
			noun += "s"
		}
		parts = append(parts, fmt.Sprintf("%d %s", byType[t], noun))
	}
	if rest := len(types) - len(parts); rest > 0 {
		parts = append(parts, fmt.Sprintf("%d other %s", rest, pluralWord(rest, "kind", "kinds")))
	}
	return strings.Join(parts, ", ")
}
