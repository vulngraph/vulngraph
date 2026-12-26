package checks

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func accessApp(policies string) asset.Asset {
	md := map[string]string{}
	if policies != "" {
		md["policies"] = policies
	}
	return asset.Asset{ID: "app", Type: "cloudflare_access_app", Provider: asset.ProviderCloudflare, Metadata: md}
}

func policy(decision, include, exclude, require string) string {
	return `{"decision":"` + decision + `","include":[` + include + `],"exclude":[` + exclude + `],"require":[` + require + `]}`
}

func TestCloudflareAccessPolicyChecks(t *testing.T) {
	for _, tt := range []struct {
		name      string
		check     string
		policies  string
		violates  bool
		evaluable bool
	}{
		{"bypass everyone", "cloudflare-access-bypass-everyone", "[" + policy("bypass", `"everyone"`, "", "") + "]", true, true},
		{"bypass everyone after an allow", "cloudflare-access-bypass-everyone", "[" + policy("allow", `"email"`, "", "") + "," + policy("bypass", `"everyone"`, "", "") + "]", true, true},
		{"bypass narrowed by IP exclude", "cloudflare-access-bypass-everyone", "[" + policy("bypass", `"everyone"`, `"ip"`, "") + "]", false, true},
		{"bypass of an IP range", "cloudflare-access-bypass-everyone", "[" + policy("bypass", `"ip"`, "", "") + "]", false, true},
		{"bypass with unmodeled require", "cloudflare-access-bypass-everyone", "[" + policy("bypass", `"everyone"`, "", `"unmodeled"`) + "]", false, false},
		{"bypass with unmodeled exclude", "cloudflare-access-bypass-everyone", "[" + policy("bypass", `"everyone"`, `"unmodeled"`, "") + "]", false, false},
		{"allow everyone", "cloudflare-access-allow-everyone", "[" + policy("allow", `"everyone"`, "", "") + "]", true, true},
		{"allow everyone with group require", "cloudflare-access-allow-everyone", "[" + policy("allow", `"everyone"`, "", `"group"`) + "]", false, true},
		{"allow everyone with unmodeled require", "cloudflare-access-allow-everyone", "[" + policy("allow", `"everyone"`, "", `"unmodeled"`) + "]", false, false},
		{"allow everyone, unmodeled only in include", "cloudflare-access-allow-everyone", "[" + policy("allow", `"everyone","unmodeled"`, "", "") + "]", true, true},
		{"allow email domain", "cloudflare-access-allow-everyone", "[" + policy("allow", `"email_domain"`, "", "") + "]", false, true},
		{"deny everyone", "cloudflare-access-allow-everyone", "[" + policy("deny", `"everyone"`, "", "") + "]", false, true},
		{"allow everyone after a deny of everyone", "cloudflare-access-allow-everyone", "[" + policy("deny", `"everyone"`, "", "") + "," + policy("allow", `"everyone"`, "", "") + "]", false, true},
		{"allow everyone before a deny of everyone", "cloudflare-access-allow-everyone", "[" + policy("allow", `"everyone"`, "", "") + "," + policy("deny", `"everyone"`, "", "") + "]", true, true},
		{"allow everyone after a narrowed deny", "cloudflare-access-allow-everyone", "[" + policy("deny", `"everyone"`, "", `"geo"`) + "," + policy("allow", `"everyone"`, "", "") + "]", true, true},
		{"allow everyone after a deny with an unmodeled require", "cloudflare-access-allow-everyone", "[" + policy("deny", `"everyone"`, "", `"unmodeled"`) + "," + policy("allow", `"everyone"`, "", "") + "]", false, false},
		{"bypass everyone after a deny of everyone", "cloudflare-access-bypass-everyone", "[" + policy("deny", `"everyone"`, "", "") + "," + policy("bypass", `"everyone"`, "", "") + "]", true, true},
		{"no policies", "cloudflare-access-no-policies", "[]", true, true},
		{"has a policy", "cloudflare-access-no-policies", "[" + policy("allow", `"email"`, "", "") + "]", false, true},
		{"unreadable policies", "cloudflare-access-no-policies", "{", false, false},
		{"null policies", "cloudflare-access-no-policies", "null", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := mustCheck(t, tt.check)
			a := accessApp(tt.policies)
			require.Equal(t, tt.violates, c.Violates(a))
			require.Equal(t, tt.evaluable, c.Evaluable(a))
		})
	}
}

// A policy read that failed leaves the key absent: the checks stay silent and
// must not let the lifecycle read that silence as a fix.
func TestCloudflareAccessChecksUnknownWithoutPolicies(t *testing.T) {
	for _, id := range []string{"cloudflare-access-bypass-everyone", "cloudflare-access-allow-everyone", "cloudflare-access-no-policies"} {
		c := mustCheck(t, id)
		a := accessApp("")
		require.False(t, c.Violates(a), id)
		require.False(t, c.Evaluable(a), id)
	}
}

func TestCloudflareCNAMETakeover(t *testing.T) {
	rec := func(name, kind, values string) asset.Asset {
		a := []asset.Asset{{ID: "r", Name: name, Type: "dns_record", Provider: asset.ProviderCloudflare, Metadata: map[string]string{"type": kind, "values": values}}}
		StampDNSTakeoverTargets(a, func(DNSTarget) Holding { return HoldingUnseen })
		return a[0]
	}
	specific, wildcard := mustCheck(t, "cloudflare-dns-cname-takeover-risk"), mustCheck(t, "cloudflare-dns-wildcard-cname-takeover-risk")
	a := rec("app.example.test", "CNAME", "old.herokuapp.com")
	require.True(t, specific.Violates(a))
	require.False(t, wildcard.Violates(a))
	w := rec("*.example.test", "CNAME", "old.herokuapp.com")
	require.False(t, specific.Violates(w))
	require.True(t, wildcard.Violates(w))
	require.False(t, specific.Violates(rec("app.example.test", "CNAME", "origin.example.test")))
	require.False(t, specific.Violates(rec("app.example.test", "A", "old.herokuapp.com")))
	require.False(t, specific.Violates(rec("app.example.test", "CNAME", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.cfargotunnel.com")))
}

func tunnelWith(ingress string) asset.Asset {
	md := map[string]string{}
	if ingress != "" {
		md["ingress"] = ingress
	}
	return asset.Asset{ID: "tunnel", Type: "cloudflare_tunnel", Provider: asset.ProviderCloudflare, Metadata: md}
}

func TestCloudflareTunnelHostnameNoAccess(t *testing.T) {
	rule := func(host, service, coverage string) string {
		out := `{"hostname":"` + host + `","service":"` + service + `"`
		if coverage != "" {
			out += `,"access_coverage":"` + coverage + `"`
		}
		return out + "}"
	}
	catchAll := `{"service":"http_status:404"}`
	for _, tt := range []struct {
		name      string
		ingress   string
		violates  bool
		evaluable bool
	}{
		{"uncovered web origin", "[" + rule("a.example.test", "http://localhost:80", "none") + "," + catchAll + "]", true, true},
		{"covered web origin", "[" + rule("a.example.test", "https://localhost", "covered") + "," + catchAll + "]", false, true},
		{"unknown coverage", "[" + rule("a.example.test", "http://localhost:80", "unknown") + "]", false, false},
		{"access not collected", "[" + rule("a.example.test", "http://localhost:80", "") + "]", false, false},
		{"one uncovered beside one unknown still fires", "[" + rule("a.example.test", "http://o", "none") + "," + rule("b.example.test", "http://o", "unknown") + "]", true, true},
		{"covered beside unknown stays unknown", "[" + rule("a.example.test", "http://o", "covered") + "," + rule("b.example.test", "http://o", "unknown") + "]", false, false},
		{"catch-all only", "[" + catchAll + "]", false, true},
		{"uncovered hostname with a status service is not an origin", "[" + rule("a.example.test", "http_status:404", "none") + "]", false, true},
		{"unix+tls origin uncovered", "[" + rule("a.example.test", "unix+tls:/run/o.sock", "none") + "]", true, true},
		{"unix+tls origin unknown coverage", "[" + rule("a.example.test", "unix+tls:/run/o.sock", "unknown") + "]", false, false},
		{"unrecognised service kind is unknown", "[" + rule("a.example.test", "grpc://o:1", "covered") + "]", false, false},
		{"unrecognised service kind beside an uncovered hostname", "[" + rule("a.example.test", "grpc://o:1", "") + "," + rule("b.example.test", "http://o", "none") + "]", true, true},
		{"hello_world is not an origin", "[" + rule("a.example.test", "hello_world", "none") + "]", false, true},
		{"bastion is not HTTP", "[" + rule("a.example.test", "bastion", "none") + "]", false, true},
		{"non-web service is not graded", "[" + rule("ssh.example.test", "ssh://localhost:22", "none") + "]", false, true},
		{"unreadable ingress", "{", false, false},
		{"null ingress", "null", false, false},
		{"ingress not read", "", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := mustCheck(t, "cloudflare-tunnel-hostname-no-access-application")
			a := tunnelWith(tt.ingress)
			require.Equal(t, tt.violates, c.Violates(a))
			require.Equal(t, tt.evaluable, c.Evaluable(a))
		})
	}
}

func TestCloudflareTunnelCheckIsACandidateNotAClaimOfExposure(t *testing.T) {
	c := mustCheck(t, "cloudflare-tunnel-hostname-no-access-application")
	require.Contains(t, []finding.Severity{finding.SeverityLow, finding.SeverityMedium}, c.Severity)
	require.Contains(t, c.Description, "not proof")
	require.NotContains(t, strings.ToLower(c.Description+c.Title), "reachable from the internet")
	a := tunnelWith(`[{"hostname":"a.example.test","service":"http://o","access_coverage":"none"}]`)
	require.Equal(t, map[string]string{"uncovered_hostnames": "a.example.test"}, c.EvidenceFor(a))
}
