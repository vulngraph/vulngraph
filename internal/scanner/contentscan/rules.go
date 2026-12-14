package contentscan

import (
	"bytes"
	"regexp"
)

// The rule pack: provider credential formats with a fixed, checkable shape.
// No generic entropy or "password=" rule: those flag every config file and
// hash in an image and bury the real keys.
//
// Each rule's regexp captures the secret value in group 1; the hit carries
// only its fingerprint.
type rule struct {
	id, title string
	re        *regexp.Regexp
}

var coreRules = []rule{
	{id: "github-token", title: "GitHub token", re: regexp.MustCompile(`\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b`)},
	{id: "github-fine-grained-token", title: "GitHub fine-grained token", re: regexp.MustCompile(`\b(github_pat_[A-Za-z0-9_]{82})\b`)},
	{id: "gitlab-token", title: "GitLab personal access token", re: regexp.MustCompile(`\b(glpat-[A-Za-z0-9_\-]{20})\b`)},
	{id: "slack-token", title: "Slack token", re: regexp.MustCompile(`\b(xox[baprs]-[0-9]{10,13}-[0-9A-Za-z\-]{10,})\b`)},
	{id: "slack-webhook", title: "Slack incoming webhook", re: regexp.MustCompile(`(https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24})`)},
	{id: "stripe-live-key", title: "Stripe live secret key", re: regexp.MustCompile(`\b((?:sk|rk)_live_[A-Za-z0-9]{24,99})\b`)},
	{id: "npm-token", title: "npm access token", re: regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`)},
	{id: "pypi-token", title: "PyPI upload token", re: regexp.MustCompile(`\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})`)},
	{id: "google-api-key", title: "Google API key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_\-]{35})\b`)},
	{id: "sendgrid-key", title: "SendGrid API key", re: regexp.MustCompile(`\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b`)},
	{id: "shopify-token", title: "Shopify access token", re: regexp.MustCompile(`\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b`)},
	{id: "digitalocean-token", title: "DigitalOcean personal access token", re: regexp.MustCompile(`\b(dop_v1_[a-f0-9]{64})\b`)},
	{id: "terraform-cloud-token", title: "Terraform Cloud API token", re: regexp.MustCompile(`\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-]{60,70})\b`)},
	{id: "dockerhub-token", title: "Docker Hub personal access token", re: regexp.MustCompile(`\b(dckr_pat_[A-Za-z0-9_\-]{27})`)},
	{id: "databricks-token", title: "Databricks personal access token", re: regexp.MustCompile(`\b(dapi[a-f0-9]{32})\b`)},
	{id: "grafana-token", title: "Grafana service account token", re: regexp.MustCompile(`\b(glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})\b`)},
	{id: "postman-key", title: "Postman API key", re: regexp.MustCompile(`\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b`)},
	{id: "linear-key", title: "Linear API key", re: regexp.MustCompile(`\b(lin_api_[A-Za-z0-9]{40})\b`)},
	{id: "anthropic-key", title: "Anthropic API key", re: regexp.MustCompile(`\b(sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,100})`)},
	{id: "openai-project-key", title: "OpenAI project API key", re: regexp.MustCompile(`\b(sk-proj-[A-Za-z0-9_\-]{48,})`)},
	{id: "azure-storage-key", title: "Azure storage account key in a connection string", re: regexp.MustCompile(`DefaultEndpointsProtocol=https?;AccountName=[a-z0-9]{3,24};AccountKey=([A-Za-z0-9+/]{86}==)`)},
	{id: "private-key", title: "Private key (PEM)", re: regexp.MustCompile(`(-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{32,}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----)`)},
}

// rules is every rule the scanner runs: the core pack and the further formats.
var rules = append(append([]rule{}, coreRules...), moreRules...)

// AWS keys are only a hit as a pair: an access key id and, in the same file,
// a 40-character secret beside a name that says it is one. A key id alone is
// an identifier, and AWS's documentation example (…EXAMPLE) is everywhere.
var (
	awsKeyID  = regexp.MustCompile(`\b((?:AKIA|ASIA)[0-9A-Z]{16})\b`)
	awsSecret = regexp.MustCompile(`(?i)aws.{0,20}secret.{0,20}?["'=:\s]{1,4}([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)`)
)

// A GCP service-account key file is JSON that says so and holds a private key.
var (
	gcpType       = regexp.MustCompile(`"type"\s*:\s*"service_account"`)
	gcpPrivateKey = regexp.MustCompile(`"private_key"\s*:\s*"(-----BEGIN PRIVATE KEY-----[^"]{32,})"`)
)

func placeholder(v []byte) bool {
	return bytes.Contains(bytes.ToUpper(v), []byte("EXAMPLE"))
}

// findSecrets runs the pack over one file's bytes.
func findSecrets(path string, body []byte) []Hit {
	var out []Hit
	add := func(r, title string, v []byte, at int) {
		out = append(out, Hit{Kind: KindSecret, Rule: r, Title: title, Path: path, Line: lineAt(body, at), Fingerprint: fingerprint(v)})
	}
	gcp := gcpType.Match(body)
	for _, r := range rules {
		if gcp && r.id == "private-key" {
			continue // reported once, as the service account key below
		}
		for _, m := range r.re.FindAllSubmatchIndex(body, 20) {
			v := body[m[2]:m[3]]
			if placeholder(v) {
				continue
			}
			add(r.id, r.title, v, m[2])
		}
	}
	if ids := awsKeyID.FindAllSubmatchIndex(body, 20); len(ids) > 0 {
		if s := awsSecret.FindSubmatchIndex(body); s != nil && !placeholder(body[s[2]:s[3]]) {
			for _, m := range ids {
				if v := body[m[2]:m[3]]; !placeholder(v) {
					add("aws-access-key-pair", "AWS access key and secret", append(append([]byte{}, v...), body[s[2]:s[3]]...), m[2])
				}
			}
		}
	}
	if gcp {
		if m := gcpPrivateKey.FindSubmatchIndex(body); m != nil {
			add("gcp-service-account-key", "GCP service account key", body[m[2]:m[3]], m[2])
		}
	}
	return out
}

func lineAt(body []byte, at int) int {
	return bytes.Count(body[:at], []byte{'\n'}) + 1
}

// ScanText runs the secret rule pack over text that is not a file in an
// image, such as an instance's user data. Hits carry fingerprints, never values.
func ScanText(name string, body []byte) []Hit { return findSecrets(name, body) }
