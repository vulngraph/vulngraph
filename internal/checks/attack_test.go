package checks

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/checks/attack"
)

// Every check an ATT&CK label names must be registered, so a renamed or deleted
// check cannot leave a technique claiming an exposure nothing flags.
func TestAttackMappingNamesRegisteredChecks(t *testing.T) {
	m, err := attack.Load()
	require.NoError(t, err)
	require.NoError(t, attack.Validate(m))
	reg := Default()
	for _, tech := range m.Techniques {
		for _, id := range tech.Checks {
			_, ok := reg.ByID(id)
			assert.True(t, ok, "technique %s names check %q, which is not registered", tech.ID, id)
		}
	}
}

func TestAttackValidateRejectsMalformedMappings(t *testing.T) {
	good := attack.Technique{ID: "T1530", Name: "n", Tactics: []string{"Collection"}, Checks: []string{"x"}}
	for name, m := range map[string]attack.Mapping{
		"no version":      {Techniques: []attack.Technique{good}},
		"bad id":          {Version: "v", Techniques: []attack.Technique{{ID: "1530", Name: "n", Tactics: []string{"c"}, Checks: []string{"x"}}}},
		"duplicate id":    {Version: "v", Techniques: []attack.Technique{good, good}},
		"no tactic":       {Version: "v", Techniques: []attack.Technique{{ID: "T1530", Name: "n", Checks: []string{"x"}}}},
		"empty label":     {Version: "v", Techniques: []attack.Technique{{ID: "T1530", Name: "n", Tactics: []string{"c"}}}},
		"duplicate check": {Version: "v", Techniques: []attack.Technique{{ID: "T1530", Name: "n", Tactics: []string{"c"}, Checks: []string{"x", "x"}}}},
	} {
		t.Run(name, func(t *testing.T) { assert.Error(t, attack.Validate(m)) })
	}
	assert.NoError(t, attack.Validate(attack.Mapping{Version: "v", Techniques: []attack.Technique{good}}))
}

func TestAttackTechniquesFor(t *testing.T) {
	m, err := attack.Load()
	require.NoError(t, err)
	assert.Equal(t, []string{"T1530", "T1537"}, m.TechniquesFor("aws-ebs-snapshot-public"))
	assert.Empty(t, m.TechniquesFor("no-such-check"))
}
