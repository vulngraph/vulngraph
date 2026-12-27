package findingctx

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// The no-fixed-version placeholder is a failed derivation: the fix line reads
// it as unknown, never as a known fix (a reader takes "no fixed version" for
// "unfixable" and ranks the finding down).
func TestFixLine(t *testing.T) {
	cases := []struct {
		name        string
		remediation string
		cve         *respond.CVEContext
		state       WhereState
		text        string
	}{
		{"a named fix", "Upgrade openssl to 3.5.7-r0.", nil, WhereKnown, "Upgrade openssl to 3.5.7-r0."},
		{"first sentence of a longer fix", "Rebuild with lib 1.2. Then redeploy.", nil, WhereKnown, "Rebuild with lib 1.2."},
		{"placeholder", finding.NoFixedVersionRemediation, nil, WhereUnknown,
			"unknown: the fixed version could not be derived from the advisory"},
		// A fleet (vm_vuln) finding written before fleetRemediation kept the
		// placeholder alone appends its roll-out sentence.
		{"fleet placeholder with a roll-out sentence", finding.NoFixedVersionRemediation +
			" Bake the fix into the group's launch template / instance template image and roll the group.", nil, WhereUnknown,
			"unknown: the fixed version could not be derived from the advisory"},
		{"fleet placeholder with a CVE fix", finding.NoFixedVersionRemediation + " Rebuild the AMI with the fix and relaunch its instances.",
			&respond.CVEContext{FixedPackage: "openssl", FixedVersion: "3.5.7-r0"}, WhereKnown, "Upgrade openssl to 3.5.7-r0."},
		{"placeholder with a CVE fix", finding.NoFixedVersionRemediation,
			&respond.CVEContext{FixedPackage: "openssl", FixedVersion: "3.5.7-r0"}, WhereKnown, "Upgrade openssl to 3.5.7-r0."},
		{"no remediation, CVE fix", "", &respond.CVEContext{FixedVersion: "3.5.7-r0"}, WhereKnown, "Upgrade libcrypto3 to 3.5.7-r0."},
		{"nothing", "", nil, WhereUnknown, "unknown: the source of this finding gave no fix"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := FindingContext{ContextPack: respond.ContextPack{
				Finding: finding.Finding{ResourceName: "libcrypto3", Remediation: tc.remediation},
				CVE:     tc.cve,
			}}
			got := fixLine(fc)
			assert.Equal(t, tc.state, got.State)
			assert.Equal(t, tc.text, got.Text)
		})
	}
}
