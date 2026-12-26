package ciem

import (
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ExternalTrustMaxAge bounds how old another connector's read of a role's
// trust policy may be and still refute an assume chain into it: a trust policy
// edited since then may admit the holder.
const ExternalTrustMaxAge = 24 * time.Hour

// ExternalReads are the principals outside the sweep that their own
// connector stored (the stored rows of ExternalTargetIDs), and what decides
// whether a stored trust policy is current enough to refute.
type ExternalReads struct {
	Principals []asset.Asset
	// SyncHealthy reports whether the connector that reads accountID
	// completed its latest sync. nil trusts no account, so nothing refutes.
	SyncHealthy func(accountID string) bool
	// Now is the time a read's age is measured at.
	Now time.Time
}

// refutationGap says why a stored principal's read trust policy cannot
// refute, "" when it can. A principal with no read trust policy is not asked.
func (e ExternalReads) refutationGap(a asset.Asset) string {
	switch age := e.Now.Sub(a.LastSeen); {
	case a.LastSeen.IsZero():
		return "its trust policy was read at an unknown time, so it cannot refute"
	case age > ExternalTrustMaxAge:
		return fmt.Sprintf("its trust policy was read %s ago, too old to refute", age.Round(time.Hour))
	case e.SyncHealthy == nil || !e.SyncHealthy(a.AccountID):
		return "the connector that read its trust policy did not complete its latest sync, so the read cannot refute"
	}
	return ""
}
