package checks

import "github.com/vulngraph/vulngraph/internal/app/asset"

// sgWorldOpenChecks are the posture checks that each report an AWS security
// group whose ingress admits 0.0.0.0/0 or ::/0 on some port. A group open
// only on TCP 80/443 fires none of them.
var sgWorldOpenChecks = []Check{
	awsSGOpenAllPorts, awsSGWorldOpenAdminPort, awsSGOpenDatabasePorts,
	awsSGOpenHighRiskPorts, awsSGOpenUnauthorizedPort,
}

// SGWorldOpen reports whether a security group fails any of the world-open
// ingress checks: the same verdict the posture findings give, so the graph's
// world-open groups and the CSPM count of them are one set.
func SGWorldOpen(a asset.Asset) bool {
	for _, c := range sgWorldOpenChecks {
		if c.Violates(a) {
			return true
		}
	}
	return false
}
