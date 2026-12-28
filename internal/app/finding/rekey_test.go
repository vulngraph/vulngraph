package finding

import (
	"testing"

	"github.com/stretchr/testify/require"

	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// A re-keyed finding maps back to the identity it had before its package's
// release joined the purl: a package finding to the same check on the
// unqualified purl, a fleet finding to the same check, purl and fleet.
func TestPredecessor(t *testing.T) {
	const check = "CVE-2026-0001"
	legacy := "pkg:deb/debian/libexample1@1.0-1+deb12u1"
	qualified := legacy + "?distro=debian-12"

	pkg := Finding{ID: dbutil.DeterministicID(check, qualified), Source: "supply_chain", ResourceType: "package", ResourceID: qualified, CheckID: check}
	id, resource, ok := Predecessor(pkg)
	require.True(t, ok)
	require.Equal(t, dbutil.DeterministicID(check, legacy), id)
	require.Equal(t, legacy, resource)

	fleet := "ami:111122223333/ami-1"
	vm := Finding{ID: dbutil.DeterministicID("vm-fleet", check, qualified, fleet), Source: "vm_vuln", ResourceID: "i-0example", CheckID: check,
		Metadata: map[string]string{"purl": qualified, "fleet_kind": "ami", "fleet_id": "111122223333/ami-1"}}
	id, resource, ok = Predecessor(vm)
	require.True(t, ok)
	require.Equal(t, dbutil.DeterministicID("vm-fleet", check, legacy, fleet), id)
	require.Equal(t, "i-0example", resource, "a fleet finding stays on its host")

	for name, f := range map[string]Finding{
		"unqualified purl":   {ID: dbutil.DeterministicID(check, legacy), Source: "supply_chain", ResourceType: "package", ResourceID: legacy, CheckID: check},
		"id not the derived": {ID: "other", Source: "supply_chain", ResourceType: "package", ResourceID: qualified, CheckID: check},
		"not a package":      {ID: "x", Source: "cspm", ResourceType: "s3_bucket", ResourceID: "bucket", CheckID: check},
	} {
		_, _, ok := Predecessor(f)
		require.False(t, ok, name)
	}
}
