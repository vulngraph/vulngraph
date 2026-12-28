package finding

import (
	"github.com/vulngraph/vulngraph/internal/purl"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// Predecessor is the identity f had before its package's distro release
// joined the purl (ADR 057): the finding id the same check had on the
// unqualified purl, and the resource it sat on. A supply-chain package
// finding is DeterministicID(check, purl); a vm_vuln fleet finding is
// DeterministicID("vm-fleet", check, purl, fleet) on its host. ok is false
// for a finding on any other resource, one whose purl carries no distro
// qualifier, or one whose id is not the one its producer derives.
//
// It is the stable identity across the re-key: the reasoning fingerprints
// hash it in place of the new id, so a plan and a verdict carried from the
// predecessor still match the finding that replaced it.
func Predecessor(f Finding) (id, resourceID string, ok bool) {
	switch {
	case f.Source == "supply_chain" && f.ResourceType == "package":
		legacy, qualified := purl.WithoutDistro(f.ResourceID)
		if !qualified || f.ID != dbutil.DeterministicID(f.CheckID, f.ResourceID) {
			return "", "", false
		}
		return dbutil.DeterministicID(f.CheckID, legacy), legacy, true
	case f.Source == vmVulnSource:
		p := f.Metadata["purl"]
		legacy, qualified := purl.WithoutDistro(p)
		fleet := f.Metadata["fleet_kind"] + ":" + f.Metadata["fleet_id"]
		if !qualified || f.ID != dbutil.DeterministicID("vm-fleet", f.CheckID, p, fleet) {
			return "", "", false
		}
		return dbutil.DeterministicID("vm-fleet", f.CheckID, legacy, fleet), f.ResourceID, true
	}
	return "", "", false
}

// vmVulnSource is the fleet findings' source (internal/jobs).
const vmVulnSource = "vm_vuln"
