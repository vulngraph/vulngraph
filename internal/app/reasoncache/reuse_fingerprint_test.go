package reasoncache

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The must-fix class (a PlanInput) moves the reasoning and reuse
// fingerprints, so the plan is reasoned again, but not the evidence, so the
// same conclusion is no new decision; member ids churned alone move neither
// the evidence nor the reuse fingerprint.
func TestReuseFingerprint_PlanInputsAreNotEvidence(t *testing.T) {
	pods := []string{"k8s_pod env=prod", "k8s_pod env=prod"}
	elevated, contained := blast("r1", pods...), blast("r1", pods...)
	elevated.PlanInputs, contained.PlanInputs = []string{"mustfix:class=elevated"}, []string{"mustfix:class=contained"}
	require.NotEqual(t, Fingerprint(elevated), Fingerprint(contained))
	require.NotEqual(t, ReuseFingerprint(elevated), ReuseFingerprint(contained))
	require.Equal(t, EvidenceFingerprint(elevated), EvidenceFingerprint(contained))

	churned := blast("r2", pods...)
	churned.PlanInputs = elevated.PlanInputs
	require.Equal(t, ReuseFingerprint(elevated), ReuseFingerprint(churned))
	require.NotEqual(t, ReuseFingerprint(elevated), EvidenceFingerprint(elevated), "the two never collide")
}
