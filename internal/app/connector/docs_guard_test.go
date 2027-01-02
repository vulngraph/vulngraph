package connector

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// docNames is how the README, the website and the connecting guide name each connector
// type. A new type needs an entry here, which is the prompt to document it.
var docNames = map[Type]string{
	TypeAWS:             "AWS",
	TypeAWSOrg:          "AWS",
	TypeGCPOrg:          "GCP",
	TypeAzureTenant:     "Azure",
	TypeGCP:             "GCP",
	TypeAzure:           "Azure",
	TypeGitHub:          "GitHub",
	TypeKubernetes:      "Kubernetes",
	TypeOkta:            "Okta",
	TypeGoogleWorkspace: "Google Workspace",
	TypeCloudflare:      "Cloudflare",
	TypeOCI:             "Oracle Cloud",
	TypeDemo:            "demo",
}

// A connector a user can create is named in the README and on the website
// (website/index.html, published as vulngraph.ai) and has a heading in the
// connecting guide. All three list providers by hand, so a connector added
// without them ships undocumented and nothing else fails.
func TestEveryConnectorTypeIsDocumented(t *testing.T) {
	raw, err := os.ReadFile("../../../openapi/domains/connector.yaml")
	require.NoError(t, err)
	var spec struct {
		Components struct {
			Schemas map[string]struct{ Enum []Type }
		}
	}
	require.NoError(t, yaml.Unmarshal(raw, &spec))
	types := spec.Components.Schemas["ConnectorType"].Enum
	require.NotEmpty(t, types, "the ConnectorType enum was not found in the API spec")

	readme, err := os.ReadFile("../../../README.md")
	require.NoError(t, err)
	guide, err := os.ReadFile("../../../docs/connecting.md")
	require.NoError(t, err)
	website, err := os.ReadFile("../../../website/index.html")
	require.NoError(t, err)
	var headings []string
	for line := range strings.SplitSeq(string(guide), "\n") {
		if strings.HasPrefix(line, "#") {
			headings = append(headings, line)
		}
	}

	for _, typ := range types {
		name, ok := docNames[typ]
		require.Truef(t, ok, "connector type %q has no entry in docNames", typ)
		require.Truef(t, typ.Valid(), "connector type %q is in the API spec but not accepted by Type.Valid", typ)
		if typ.IsOrg() && typ == TypeAWSOrg {
			// AWS organization onboarding has its own page.
			continue
		}
		require.Truef(t, strings.Contains(string(readme), name), "README.md does not mention %s (connector type %q)", name, typ)
		require.Truef(t, strings.Contains(string(website), name), "website/index.html does not mention %s (connector type %q)", name, typ)
		if typ == TypeDemo {
			// The demo needs no setup, so the guide has no section for it.
			continue
		}
		documented := false
		for _, h := range headings {
			documented = documented || strings.Contains(h, name)
		}
		require.Truef(t, documented, "docs/connecting.md has no heading for %s (connector type %q)", name, typ)
	}
}

func TestEKSDiscoveryKeysDocumented(t *testing.T) {
	guide, err := os.ReadFile("../../../docs/connecting.md")
	require.NoError(t, err)
	for _, key := range []string{ConfigKeyDiscoverEKS, ConfigKeyEKSEndpointAllowCIDRs, ChildKeyAWSConnectorID} {
		require.Contains(t, string(guide), key)
	}
}
