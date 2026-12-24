package checks

import "github.com/vulngraph/vulngraph/internal/app/asset"

// sgWorldOpenChecks are the posture checks that each report an AWS security
// group whose ingress admits 0.0.0.0/0 or ::/0 on some port. A group open
// only on TCP 80/443 fires none of them.
var sgWorldOpenChecks = []Check{
	awsSGOpenAllPorts, awsSGWorldOpenAdminPort, awsSGOpenDatabasePorts,
	awsSGOpenHighRiskPorts, awsSGOpenUnauthorizedPort,
}

// SGWorldOpen reports whether an AWS security group fails any of the
// world-open ingress checks: the same verdict the posture findings give, so the
// graph's world-open groups and the CSPM count of them are one set. The checks
// read AWS rules; any other provider's security_group (an Azure NSG, with
// sources such as * and Internet and deny rules) is not graded here.
func SGWorldOpen(a asset.Asset) bool {
	if a.Provider != asset.ProviderAWS {
		return false
	}
	for _, c := range sgWorldOpenChecks {
		if c.Violates(a) {
			return true
		}
	}
	return false
}
