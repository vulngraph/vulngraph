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

// corpusEnv names the environment variable that points at a checkout of each
// corpus, and the function that lists its scenario IDs from that checkout.
var corpusEnv = map[string]struct {
	env string
	ids func(dir string) ([]string, error)
}{
	goatcoverage.CNAPPgoat: {"CNAPPGOAT_SCENARIOS_DIR", cnappgoatIDs},
	goatcoverage.CloudGoat: {"CLOUDGOAT_SCENARIOS_DIR", cloudgoatIDs},
	goatcoverage.Stratus:   {"STRATUS_TECHNIQUES_DIR", stratusIDs},
}

// providerOf returns the provider a rule's scenarios target when the ID begins
// with one, and "" otherwise (kubernetes, entra-id and eks are not providers).
func providerOf(match string) string {
	first := strings.FieldsFunc(match, func(r rune) bool { return r == '-' || r == '.' })[0]
	switch first {
	case "aws", "gcp", "azure":
		return first
	}
	return ""
}

// TestGoatCoverageIsWellFormed holds each mapping to its status contract and,
// the part a YAML schema cannot see, to the registry: every check ID it names
// is registered, on the provider the scenario targets. A renamed or deleted
// check would otherwise leave a scenario claiming coverage nothing provides.
func TestGoatCoverageIsWellFormed(t *testing.T) {
	reg := Default()
	for _, name := range goatcoverage.Names() {
		t.Run(name, func(t *testing.T) {
			c, err := goatcoverage.LoadNamed(name)
			require.NoError(t, err)
			require.NoError(t, goatcoverage.Validate(c))
			for _, r := range c.Rules {
				platform := providerOf(r.Match)
				for _, id := range r.CheckIDs {
					chk, ok := reg.ByID(id)
					require.True(t, ok, "rule %q names check %q, which is not registered", r.Match, id)
					if platform != "" {
						require.Equal(t, platform, string(chk.Provider),
							"rule %q names check %q from another provider", r.Match, id)
					}
				}
			}
		})
	}
}

// TestGoatCoverageMapsEveryScenario walks a checkout of each corpus and
// requires every scenario to match a rule, so a scenario added upstream cannot
// go unjudged, and every rule to match at least one scenario. A corpus without
// its checkout is skipped.
func TestGoatCoverageMapsEveryScenario(t *testing.T) {
	for _, name := range goatcoverage.Names() {
		t.Run(name, func(t *testing.T) {
			src := corpusEnv[name]
			dir := os.Getenv(src.env)
			if dir == "" {
				t.Skipf("%s is not set", src.env)
			}
			c, err := goatcoverage.LoadNamed(name)
			require.NoError(t, err)
			ids, err := src.ids(dir)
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
		})
	}
}

// subdirs lists the directory names directly under dir.
func subdirs(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// cnappgoatIDs lists <module>-<platform>-<name> for each three-level directory
// under the scenarios folder.
func cnappgoatIDs(dir string) ([]string, error) {
	var ids []string
	mods, err := subdirs(dir)
	if err != nil {
		return nil, err
	}
	for _, m := range mods {
		plats, err := subdirs(filepath.Join(dir, m))
		if err != nil {
			return nil, err
		}
		for _, p := range plats {
			names, err := subdirs(filepath.Join(dir, m, p))
			if err != nil {
				return nil, err
			}
			for _, n := range names {
				ids = append(ids, m+"-"+p+"-"+n)
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// cloudgoatIDs lists <platform>-<scenario> for each directory under the
// scenarios folder, leaving out the template.
func cloudgoatIDs(dir string) ([]string, error) {
	var ids []string
	plats, err := subdirs(dir)
	if err != nil {
		return nil, err
	}
	for _, p := range plats {
		names, err := subdirs(filepath.Join(dir, p))
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			if n != "scenario_template" {
				ids = append(ids, p+"-"+n)
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// stratusIDs lists <platform>.<tactic>.<technique> for each three-level
// directory under attacktechniques.
func stratusIDs(dir string) ([]string, error) {
	var ids []string
	plats, err := subdirs(dir)
	if err != nil {
		return nil, err
	}
	for _, p := range plats {
		tactics, err := subdirs(filepath.Join(dir, p))
		if err != nil {
			return nil, err
		}
		for _, tc := range tactics {
			techs, err := subdirs(filepath.Join(dir, p, tc))
			if err != nil {
				return nil, err
			}
			for _, tech := range techs {
				ids = append(ids, p+"."+tc+"."+tech)
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}
