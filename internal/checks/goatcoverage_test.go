package checks

import (
	"os"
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

// The platform follows the module in CNAPPgoat IDs and comes first in the other corpora.
func providerOf(name, match string) string {
	platform, _, _ := strings.Cut(match, ".")
	if name == goatcoverage.CNAPPgoat {
		_, match, _ = strings.Cut(match, "-")
	}
	if name != goatcoverage.Stratus {
		platform, _, _ = strings.Cut(match, "-")
	}
	switch platform {
	case "aws", "gcp", "azure":
		return platform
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
				platform := providerOf(name, r.Match)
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

// TestGoatCoverageMapsEveryScenario always checks the pinned upstream inventory.
// The weekly job supplies fresh directory trees to detect additions even when a
// broad wildcard would automatically match a new technique.
func TestGoatCoverageMapsEveryScenario(t *testing.T) {
	for _, name := range goatcoverage.Names() {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "goat", name+".txt"))
			require.NoError(t, err)
			rev, body, ok := strings.Cut(string(data), "\n")
			require.True(t, ok)
			require.Regexp(t, `^# [0-9a-f]{40}$`, rev)
			ids := strings.Fields(body)
			require.NotEmpty(t, ids)
			require.True(t, sort.StringsAreSorted(ids))
			c, err := goatcoverage.LoadNamed(name)
			require.NoError(t, err)
			reg := Default()
			used := map[string]bool{}
			for i, id := range ids {
				if i > 0 {
					require.NotEqual(t, ids[i-1], id)
				}
				rule, ok := c.Match(id)
				require.True(t, ok, "unmapped %s", id)
				used[rule.Match] = true
				if platform := providerOf(name, id); platform != "" {
					for _, checkID := range rule.CheckIDs {
						check, ok := reg.ByID(checkID)
						require.True(t, ok, checkID)
						require.Equal(t, platform, string(check.Provider), "%s maps to %s", id, checkID)
					}
				}
			}
			for _, r := range c.Rules {
				require.True(t, used[r.Match], "rule %q wins no scenario", r.Match)
			}
			src := corpusEnv[name]
			if dir := os.Getenv(src.env); dir != "" {
				live, err := src.ids(dir)
				require.NoError(t, err)
				require.Equal(t, ids, live, "upstream inventory changed; review grades before refreshing the pin")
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
