package checks

import (
	"encoding/json"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// cloudflarePolicy is one entry of the Access application's "policies"
// metadata: selector kinds only, in the order Cloudflare lists them.
type cloudflarePolicy struct {
	Decision string   `json:"decision"`
	Include  []string `json:"include"`
	Exclude  []string `json:"exclude"`
	Require  []string `json:"require"`
}

// cloudflarePolicies parses the policies; ok is false when they were not read.
func cloudflarePolicies(a asset.Asset) ([]cloudflarePolicy, bool) {
	raw, present := a.Metadata["policies"]
	if !present {
		return nil, false
	}
	var policies []cloudflarePolicy
	if err := json.Unmarshal([]byte(raw), &policies); err != nil || policies == nil {
		return nil, false
	}
	return policies, true
}

// cloudflareBroadPolicy reports whether a policy with the decision admits
// everyone, and whether the answer is settled. A policy admits everyone when
// its include has the "everyone" selector and nothing in exclude or require
// narrows it. A narrowing selector of a kind the collector does not model
// leaves the answer unsettled: it could be what restricts the policy.
//
// Policies are stored in precedence order and Cloudflare stops at the first
// allow or deny that matches, so an allow policy that follows a deny of
// everyone admits nobody and is not reported. Bypass policies are evaluated
// before allow and deny, so a deny never shadows one.
func cloudflareBroadPolicy(a asset.Asset, decision string) (violates, settled bool) {
	policies, ok := cloudflarePolicies(a)
	if !ok {
		return false, false
	}
	settled = true
	maybeDenied := false
	for _, p := range policies {
		if !slices.Contains(p.Include, "everyone") {
			continue
		}
		unnarrowed := len(p.Exclude)+len(p.Require) == 0
		unmodeled := slices.Contains(p.Exclude, "unmodeled") || slices.Contains(p.Require, "unmodeled")
		if p.Decision == "deny" && decision == "allow" {
			if unnarrowed {
				return false, settled
			}
			maybeDenied = maybeDenied || unmodeled
			continue
		}
		if p.Decision != decision {
			continue
		}
		if unnarrowed {
			return !maybeDenied, !maybeDenied
		}
		if unmodeled {
			settled = false
		}
	}
	return false, settled
}

func cloudflareChecks() []Check {
	return []Check{
		cloudflareAccessBypassEveryone, cloudflareAccessAllowEveryone, cloudflareAccessNoPolicies,
		cloudflareDNSCNAMETakeoverRisk, cloudflareDNSWildcardCNAMETakeoverRisk,
	}
}

var cloudflareAccessBypassEveryone = Check{
	ID:          "cloudflare-access-bypass-everyone",
	Title:       "Access application has a bypass policy that admits everyone",
	Description: "A bypass policy includes the everyone selector with no exclude or require selector. Cloudflare skips authentication for traffic that matches it, so anyone on the internet reaches the application without signing in.",
	Remediation: "Narrow the policy to the paths or networks that must be public, for example a bypass limited to an IP range, or change its action to allow with an identity requirement. Confirm the application's public destinations do not include more than the intended paths.",
	Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderCloudflare, AssetType: "cloudflare_access_app",
	TableProbes: []string{`[{"decision":"bypass","include":["everyone"]}]`},
	Violates: func(a asset.Asset) bool {
		v, _ := cloudflareBroadPolicy(a, "bypass")
		return v
	},
	Conclusive: func(a asset.Asset) bool {
		_, settled := cloudflareBroadPolicy(a, "bypass")
		return settled
	},
}

var cloudflareAccessAllowEveryone = Check{
	ID:          "cloudflare-access-allow-everyone",
	Title:       "Access application has an allow policy that admits everyone",
	Description: "An allow policy includes the everyone selector with no exclude or require selector, and no earlier policy denies everyone, so it admits anyone who can sign in with a login method the account has enabled. With one-time PIN enabled that is anyone with an email address.",
	Remediation: "Replace the everyone selector with the emails, email domains, identity provider groups or service tokens that should reach the application, or add a require selector such as an identity provider group.",
	Type:        "exposure", Severity: finding.SeverityMedium, Provider: asset.ProviderCloudflare, AssetType: "cloudflare_access_app",
	TableProbes: []string{`[{"decision":"allow","include":["everyone"]}]`},
	Violates: func(a asset.Asset) bool {
		v, _ := cloudflareBroadPolicy(a, "allow")
		return v
	},
	Conclusive: func(a asset.Asset) bool {
		_, settled := cloudflareBroadPolicy(a, "allow")
		return settled
	},
}

var cloudflareAccessNoPolicies = Check{
	ID:          "cloudflare-access-no-policies",
	Title:       "Access application has no policies",
	Description: "The application has no Access policy. Cloudflare denies every request to an application with no matching policy, so the application is unusable or its policies were removed without removing the application. It is not evidence of exposure.",
	Remediation: "Attach the policies that describe who should reach the application, or delete the application if it is no longer used.",
	Type:        "misconfiguration", Severity: finding.SeverityLow, Provider: asset.ProviderCloudflare, AssetType: "cloudflare_access_app",
	TableProbes: []string{"[]"},
	Violates: func(a asset.Asset) bool {
		policies, ok := cloudflarePolicies(a)
		return ok && len(policies) == 0
	},
	Conclusive: func(a asset.Asset) bool {
		_, ok := cloudflarePolicies(a)
		return ok
	},
}

var cloudflareDNSCNAMETakeoverRisk = Check{
	ID:          "cloudflare-dns-cname-takeover-risk",
	Title:       "Cloudflare CNAME points to a takeover-prone service endpoint (verify ownership)",
	Description: "The Cloudflare DNS CNAME record points to a third-party service platform. If the target resource is deleted or unclaimed, an attacker can register it and serve content from this subdomain. Pattern-matched only: a live, owned target fires this too; confirm the target is unclaimed before treating it as a takeover.",
	Remediation: "Verify the target resource is actively claimed. Delete the CNAME if the service is deprovisioned.",
	Type:        "hygiene", Severity: finding.SeverityMedium, Provider: asset.ProviderCloudflare, AssetType: "dns_record",
	Violates: func(a asset.Asset) bool { return !isWildcardCNAME(a) && cnameTakeoverViolates(a) },
}

var cloudflareDNSWildcardCNAMETakeoverRisk = Check{
	ID:          "cloudflare-dns-wildcard-cname-takeover-risk",
	Title:       "Cloudflare wildcard CNAME points to a service endpoint susceptible to subdomain takeover",
	Description: "The wildcard Cloudflare DNS record points to a third-party service. An attacker who claims the target can serve from any matching subdomain. Pattern-matched only: confirm the target is actually unclaimed.",
	Remediation: "Verify the target resource is owned and delete the wildcard CNAME if deprovisioned.",
	Type:        "hygiene", Severity: finding.SeverityHigh, Provider: asset.ProviderCloudflare, AssetType: "dns_record",
	Violates: func(a asset.Asset) bool { return isWildcardCNAME(a) && cnameTakeoverViolates(a) },
}
