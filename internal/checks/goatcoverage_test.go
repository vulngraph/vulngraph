package checks

import (
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/checks/goatcoverage"
)

// TestGoatCoverageIsWellFormed holds the CNAPPgoat mapping to its status
// contract and, the part a YAML schema cannot see, to the registry: every
// check ID it names is registered, on the provider the scenario targets. A
// renamed or deleted check would otherwise leave a scenario claiming coverage
// nothing provides.
func TestGoatCoverageIsWellFormed(t *testing.T) {
	c, err := goatcoverage.Load()
	require.NoError(t, err)
	require.NoError(t, goatcoverage.Validate(c))

	reg := Default()
	for _, r := range c.Rules {
		platform := strings.SplitN(r.Match, "-", 3)[1]
		for _, id := range r.CheckIDs {
			chk, ok := reg.ByID(id)
			require.True(t, ok, "rule %q names check %q, which is not registered", r.Match, id)
			if platform != "*" {
				require.Equal(t, platform, string(chk.Provider),
					"rule %q names check %q from another provider", r.Match, id)
			}
		}
	}
}

// TestGoatCoverageMapsEveryScenario walks a checkout of the scenario corpus
// (CNAPPGOAT_SCENARIOS_DIR, the scenarios folder holding <module>/<platform>/
// <name>) and requires every scenario to match a rule, so a scenario added
// upstream cannot go unjudged. Without the checkout the test is skipped.
func TestGoatCoverageMapsEveryScenario(t *testing.T) {
	dir := os.Getenv("CNAPPGOAT_SCENARIOS_DIR")
	if dir == "" {
		t.Skip("CNAPPGOAT_SCENARIOS_DIR is not set")
	}
	c, err := goatcoverage.Load()
	require.NoError(t, err)

	ids, err := scenarioIDs(dir)
	require.NoError(t, err)
	require.NotEmpty(t, ids)

	var unmapped []string
	for _, id := range ids {
		if _, ok := c.Match(id); !ok {
			unmapped = append(unmapped, id)
		}
	}
	require.Empty(t, unmapped, "scenarios with no coverage rule")

	for _, r := range c.Rules {
		matched := false
		for _, id := range ids {
			if ok, _ := path.Match(r.Match, id); ok {
				matched = true
				break
			}
		}
		require.True(t, matched, "rule %q matches no scenario in the corpus", r.Match)
	}
}

// scenarioIDs lists <module>-<platform>-<name> for each three-level directory.
func scenarioIDs(dir string) ([]string, error) {
	var ids []string
	mods, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, m := range mods {
		if !m.IsDir() {
			continue
		}
		plats, err := os.ReadDir(filepath.Join(dir, m.Name()))
		if err != nil {
			return nil, err
		}
		for _, p := range plats {
			if !p.IsDir() {
				continue
			}
			names, err := os.ReadDir(filepath.Join(dir, m.Name(), p.Name()))
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				if n.IsDir() {
					ids = append(ids, m.Name()+"-"+p.Name()+"-"+n.Name())
				}
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}
