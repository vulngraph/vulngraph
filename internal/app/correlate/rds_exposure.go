package correlate

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// rdsExposure grades a publicly accessible RDS instance against its VPC
// security groups. publicly_accessible gives the instance a public DNS name;
// only a group rule admitting the internet puts a client on it, so the flag
// alone is not a path.
//
//   - demoted: every subnet is observed private, or every group was read and
//     admits only private ranges or other security groups (a self-reference);
//   - possible (always: a database still asks for credentials): a group admits
//     either internet on some port, admits a public allowlist, or admits a
//     managed prefix list whose entries are not read;
//   - unknown: no groups are recorded or one was not read. The caller keeps
//     the flag-only possible edge it has always drawn: an unread group must
//     not read as closed.
func rdsExposure(g Graph, db asset.Asset) (edge asset.Edge, demotion string, handled bool) {
	basis, private := routeBasis(db, false)
	if private {
		return asset.Edge{}, demotedPrivateSubnet, true
	}
	ids := splitValues(db.Metadata["security_groups"])
	if len(ids) == 0 {
		return asset.Edge{}, "", false
	}
	sgs := make([]asset.Asset, 0, len(ids))
	for _, id := range ids {
		sg, ok := g.SecurityGroup(id)
		if !ok || !sgIngressObserved(sg) {
			return asset.Edge{}, "", false
		}
		sgs = append(sgs, sg)
	}
	adm := admissionFor(sgs, func(r ingressRule) bool { return checks.PortAddressed(r.Protocol) })
	props := map[string]string{"security_group": strings.Join(ids, ","), "exposure_basis": basis}
	switch {
	case adm.v4World || adm.v6World:
		props["ports"] = worldOpenSGPorts(sgs)
		return exposureEdge(db, "rds_publicly_accessible", asset.PublicAccessPossible, props), "", true
	case adm.prefix:
		return exposureEdge(db, "aws_sg_prefix_list_unread", asset.PublicAccessPossible, props), "", true
	case adm.public:
		return exposureEdge(db, "aws_sg_public_allowlist", asset.PublicAccessPossible, props), "", true
	}
	return asset.Edge{}, demotedECSGroupsClosed, true
}
