package checks

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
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
		return asset.Asset{ID: "r", Name: name, Type: "dns_record", Provider: asset.ProviderCloudflare, Metadata: map[string]string{"type": kind, "values": values}}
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
