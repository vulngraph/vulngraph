package contentscan

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Samples are built at run time from repeated characters, so no
// credential-shaped literal sits in the repository for a secret scanner to flag.
func uuid() string {
	return rep("a", 8) + "-" + rep("a", 4) + "-" + rep("a", 4) + "-" + rep("a", 4) + "-" + rep("a", 12)
}

func moreSamples() map[string]string {
	a, A := func(n int) string { return rep("a", n) }, func(n int) string { return rep("A", n) }
	return map[string]string{
		"alibaba-access-key":         "LTAI" + a(20),
		"atlassian-api-token":        "ATATT3" + a(110),
		"adafruit-io-key":            "aio_" + a(28),
		"age-secret-key":             "AGE-SECRET-KEY-1" + rep("Q", 58),
		"airtable-token":             "pat" + a(14) + "." + a(64),
		"artifactory-api-key":        "AKCp" + a(69),
		"clojars-token":              "CLOJARS_" + a(60),
		"doppler-token":              "dp.pt." + a(43),
		"duffel-token":               "duffel_test_" + a(43),
		"dynatrace-token":            "dt0c01." + A(24) + "." + A(64),
		"easypost-key":               "EZAK" + a(54),
		"frameio-token":              "fio-u-" + a(64),
		"vault-token":                "hvs." + a(95),
		"heroku-api-key":             "HRKU-AA" + a(58),
		"hubspot-token":              "pat-na1-" + uuid(),
		"infracost-key":              "ico-" + a(32),
		"mailgun-key":                "key-" + a(32),
		"mailchimp-key":              a(32) + "-us12",
		"newrelic-user-key":          "NRAK-" + A(27),
		"newrelic-insert-key":        "NRII-" + a(32),
		"newrelic-browser-key":       "NRJS-" + a(19),
		"notion-token":               "ntn_" + rep("0", 11) + a(32),
		"openai-legacy-key":          "sk-" + a(20) + "T3BlbkFJ" + a(20),
		"openai-service-key":         "sk-svcacct-" + a(60),
		"planetscale-token":          "pscale_tkn_" + a(40),
		"prefect-token":              "pnu_" + a(36),
		"pulumi-token":               "pul-" + a(40),
		"readme-key":                 "rdme_" + a(70),
		"rubygems-key":               "rubygems_" + a(48),
		"scalingo-token":             "tk-us-" + a(48),
		"sentry-org-token":           "sntrys_eyJ" + a(110),
		"square-access-token":        "EAAA" + a(60),
		"square-oauth-secret":        "sq0csp-" + a(43),
		"stripe-webhook-secret":      "whsec_" + a(32),
		"twilio-api-key":             "SK" + a(32),
		"telegram-bot-token":         "12345678:AA" + a(33),
		"typeform-token":             "tfp_" + a(59),
		"yandex-token":               "AQVN" + a(36),
		"discord-webhook":            "https://discord.com/api/webhooks/" + rep("1", 18) + "/" + a(65),
		"teams-webhook":              "https://contoso.webhook.office.com/webhookb2/" + uuid() + "@" + uuid() + "/IncomingWebhook/" + a(32) + "/" + uuid(),
		"slack-app-token":            "xapp-1-" + A(11) + "-" + rep("1", 13) + "-" + a(20),
		"cloudflare-origin-ca-key":   "v1.0-" + a(24) + "-" + a(146),
		"google-oauth-client-secret": "GOCSPX-" + a(28),
		"google-oauth-access-token":  "ya29." + a(60),
		"huggingface-token":          "hf_" + a(34),
		"replicate-token":            "r8_" + a(37),
		"groq-key":                   "gsk_" + a(52),
		"perplexity-key":             "pplx-" + a(48),
		"xai-key":                    "xai-" + a(80),
		"openrouter-key":             "sk-or-v1-" + a(64),
		"pinecone-key":               "pcsk_" + a(55),
		"langsmith-key":              "lsv2_pt_" + a(32) + "_" + a(10),
		"supabase-token":             "sbp_" + a(40),
		"netlify-token":              "nfp_" + a(36),
		"sourcegraph-token":          "sgp_" + a(40),
		"octopus-key":                "API-" + A(26),
		"pgp-private-key":            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n" + a(60) + "\n-----END PGP PRIVATE KEY BLOCK-----",
		"adobe-client-secret":        "p8e-" + a(32),
		"shippo-token":               "shippo_live_" + a(40),
		"nuget-key":                  "oy2" + a(43),
		"contentful-token":           "CFPAT-" + a(43),
		"gitlab-runner-token":        "glrt-" + a(20),
		"gitlab-pipeline-trigger":    "glptt-" + a(40),
		"gitlab-runner-registration": "GR1348941" + a(20),
		"azure-ad-client-secret":     "abc8Q~" + a(34),
		"aws-bedrock-key":            "ABSK" + a(110),
		"plaid-token":                "access-production-" + uuid(),
		"braintree-token":            "access_token$production$" + a(16) + "$" + a(32),
		"launchdarkly-key":           "api-" + uuid(),
		"tailscale-key":              "tskey-auth-" + a(12) + "-" + a(24),
		"grafana-cloud-token":        "glc_" + a(40),
		"circleci-token":             "CCIPAT_" + a(12) + "_" + a(40),
		"buildkite-token":            "bkua_" + a(40),
	}
}

func TestMoreRules_EveryRuleHasASampleThatHitsIt(t *testing.T) {
	samples := moreSamples()
	for _, r := range moreRules {
		s, ok := samples[r.id]
		require.True(t, ok, "rule %s has no sample", r.id)
		var rules []string
		for _, h := range findSecrets("/f", []byte("token = "+s+"\n")) {
			rules = append(rules, h.Rule)
			assert.NotContains(t, h.Fingerprint, s, "a hit carries a fingerprint, never the value")
		}
		assert.Contains(t, rules, r.id, "sample for %s did not match it (got %v)", r.id, rules)
	}
	assert.Len(t, samples, len(moreRules), "a sample names no rule")
}

func TestMoreRules_IDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range rules {
		assert.False(t, seen[r.id], "duplicate rule id %s", r.id)
		seen[r.id] = true
	}
}

func TestMoreRules_OrdinaryTextIsNotAHit(t *testing.T) {
	for name, body := range map[string]string{
		"prose":        "The quick brown fox jumps over the lazy dog; key-value stores and api-gateway docs.",
		"short tokens": "ghp_short hf_abc sk-abc pat-na1-x key-123 api-123 glc_abc",
		"url":          "see https://example.com/api/webhooks/1/abc and https://discord.com/channels/1/2",
		"hex":          rep("a", 64),
		"example":      "LTAI" + rep("a", 10) + "EXAMPLE" + rep("a", 3),
	} {
		assert.Empty(t, findSecrets("/f", []byte(body)), name)
	}
}

func TestWebhookSecretsInFileContent(t *testing.T) {
	for rule, token := range map[string]string{
		"slack-webhook":   "https://hooks.slack.com/services/T" + rep("A", 8) + "/B" + rep("A", 8) + "/" + rep("a", 24),
		"discord-webhook": moreSamples()["discord-webhook"],
	} {
		t.Run(rule, func(t *testing.T) {
			for _, tc := range []struct {
				body string
				want bool
			}{
				{"before\ncallback = \"" + token + "\"\nafter", true},
				{strings.Replace(token, ".com/", ".com.example.org/", 1), false},
			} {
				found := false
				for _, hit := range findSecrets("/config", []byte(tc.body)) {
					if hit.Rule == rule {
						found = true
					}
				}
				assert.Equal(t, tc.want, found)
			}
		})
	}
}
