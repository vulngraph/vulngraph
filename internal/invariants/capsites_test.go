package invariants

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// C0: every bound DiscoverCapSites finds is seeded in caps.yaml or exempt in
// caps_exempt.yaml with a reason, and every entry still names a bound. Run
// with -update to propose entries for new bounds (proposed: true, for a
// reviewer to confirm or move to caps.yaml).
func TestC0_EveryCapIsCatalogued(t *testing.T) {
	sites, err := DiscoverCapSites(repoRoot)
	require.NoError(t, err)
	require.NotEmpty(t, sites)
	cat, err := Load()
	require.NoError(t, err)
	exempt, err := LoadCapsExempt()
	require.NoError(t, err)
	seeded := map[string]bool{}
	for _, c := range cat.Caps.Caps {
		if file, ident, ok := strings.Cut(c.Source, " "); ok {
			seeded[file+" "+CapSiteConst+" "+ident] = true
		}
	}
	found := map[string]bool{}
	var missing []string
	for _, s := range sites {
		found[s.Key()] = true
		if _, ok := exempt.Sites[s.Key()]; !ok && !seeded[s.Key()] {
			missing = append(missing, s.Key())
			if *update {
				exempt.Sites[s.Key()] = CapExemption{Reason: proposeCapReason(s), Proposed: true}
			}
		}
	}
	for key, e := range exempt.Sites {
		if !found[key] {
			if *update {
				delete(exempt.Sites, key)
				continue
			}
			t.Errorf("caps_exempt.yaml: %s names no bound any more", key)
		}
		if _, ok := exempt.Reasons[e.Reason]; !ok {
			t.Errorf("caps_exempt.yaml: %s gives reason %q, which reasons does not define", key, e.Reason)
		}
		if seeded[key] {
			t.Errorf("caps_exempt.yaml: %s is seeded in caps.yaml; drop its exemption", key)
		}
	}
	if *update {
		require.NoError(t, os.WriteFile("caps_exempt.yaml", []byte(capsExemptDoc(exempt)), 0o644))
		t.Logf("proposed %d entries", len(missing))
		return
	}
	for _, m := range missing {
		t.Errorf("C0: %s is a bound neither caps.yaml seeds nor caps_exempt.yaml exempts (go test ./internal/invariants -run TestC0 -update proposes one)", m)
	}
	proposed := 0
	for _, e := range exempt.Sites {
		if e.Proposed {
			proposed++
		}
	}
	t.Logf("%d of %d cap sites still proposed, awaiting review", proposed, len(exempt.Sites))
}

var workBound = regexp.MustCompile(`(?i)concurren|worker|parallel|batch|page|timeout|retr|attempt|bytes|size|len|chunk|inflight|depth|wait|backoff|rate|burst|conn|pool|buffer|memory|mb\b`)

// proposeCapReason is the heuristic's guess, for a reviewer to confirm.
func proposeCapReason(s CapSite) string {
	switch {
	case s.Kind == CapSiteProbe:
		return "probe"
	case s.Kind == CapSiteSlice:
		return "unreviewed"
	case workBound.MatchString(s.Name):
		return "work"
	}
	return "unreviewed"
}

func TestDiscoverCapSites_Shapes(t *testing.T) {
	sites, err := DiscoverCapSites(repoRoot)
	require.NoError(t, err)
	keys := make([]string, len(sites))
	for i, s := range sites {
		keys[i] = s.Key()
	}
	// The seeded bounds caps.yaml names by const are found.
	require.Contains(t, keys, "internal/app/govern/service.go const pendingScanLimit")
	for _, kind := range []string{CapSiteConst, CapSiteProbe, CapSiteSlice} {
		require.Truef(t, slices.ContainsFunc(sites, func(s CapSite) bool { return s.Kind == kind }), "no %s site found", kind)
	}
}

const capsExemptHeader = `# Cap discovery (C0, ADR 118, docs/invariants.md). Every bound
# DiscoverCapSites finds (a const named *Limit, *Max or *Cap, a LIMIT ? read
# with a +1 probe, a [:n] cut after a len check) is either seeded in caps.yaml,
# where C1 and C2 check that every surface says when it was reached, or listed
# here with the reason it needs no seeding. An entry with proposed: true was
# written by the heuristic (go test ./internal/invariants -run TestC0 -update)
# and is checked like a reviewed one until a reviewer confirms or moves it.
`

func capsExemptDoc(c CapsExempt) string {
	var b strings.Builder
	b.WriteString(capsExemptHeader)
	b.WriteString("version: 1\nreasons:\n")
	reasons := make([]string, 0, len(c.Reasons))
	for r := range c.Reasons {
		reasons = append(reasons, r)
	}
	slices.Sort(reasons)
	for _, r := range reasons {
		b.WriteString("  " + r + ": " + yamlQuote(c.Reasons[r]) + "\n")
	}
	b.WriteString("sites:\n")
	keys := make([]string, 0, len(c.Sites))
	for k := range c.Sites {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		e := c.Sites[k]
		b.WriteString("  " + yamlQuote(k) + ": {reason: " + e.Reason)
		if e.Proposed {
			b.WriteString(", proposed: true")
		}
		b.WriteString("}\n")
	}
	return b.String()
}

func yamlQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
