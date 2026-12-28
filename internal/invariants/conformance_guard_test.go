package invariants

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var registeredCollector = regexp.MustCompile(`"github\.com/vulngraph/vulngraph/internal/collect/([a-z0-9]+)"`)

// Every provider the worker registers a collector for runs the conformance
// kit (internal/invariants/conformance) in its own package, or is exempt as
// "CK:<provider> kit" with a reason and an expiry (docs/invariants.md).
func TestEveryProviderRunsTheConformanceKit(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repoRoot, "cmd/graph/collect_registry.go"))
	require.NoError(t, err)
	cat, err := Load()
	require.NoError(t, err)
	providers := registeredCollector.FindAllStringSubmatch(string(src), -1)
	require.NotEmpty(t, providers)
	for _, m := range providers {
		provider := m[1]
		test, err := os.ReadFile(filepath.Join(repoRoot, "internal/collect", provider, "conformance_test.go"))
		runs := err == nil && strings.Contains(string(test), "conformance.Faulted(")
		e, exempt := cat.Exemption("CK:" + provider + " kit")
		switch {
		case runs && exempt:
			t.Errorf("%s runs the conformance kit: drop its CK:%s kit exemption", provider, provider)
		case !runs && !exempt:
			t.Errorf("%s registers a collector and runs no conformance kit (internal/collect/%s/conformance_test.go calling conformance.Faulted), and exempt.yaml has no CK:%s kit", provider, provider, provider)
		case exempt && e.ExpectedFail != "":
			t.Errorf("CK:%s kit is an exemption, not an expected failure", provider)
		}
	}
}
