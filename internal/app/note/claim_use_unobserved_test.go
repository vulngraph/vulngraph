package note

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestUseUnobservedRequiresFreshHumanAttestation(t *testing.T) {
	now := time.Now()
	n := Note{SubjectKind: SubjectAsset, Relation: RelationDeploysFrom, Status: StatusConfirmed, ExpiresAt: now.Add(time.Hour), VerifyBy: now.Add(time.Hour)}
	c := NextCheck("n", nil, Observation{State: CheckUnobserved}, now)
	require.Equal(t, CheckUnobserved, c.State)
	require.Equal(t, UseAnswer, Use(n, &c, now, CheckFreshWithin))
	c.CheckedAt = now.Add(-CheckFreshWithin - time.Second)
	require.Equal(t, UseVerifyFirst, Use(n, &c, now, CheckFreshWithin))
	c.CheckedAt = now
	n.VerifyBy = now
	require.Equal(t, UseVerifyFirst, Use(n, &c, now, CheckFreshWithin))
	n.VerifyBy = now.Add(time.Hour)
	n.Status = StatusProposed
	require.Equal(t, UseLead, Use(n, &c, now, CheckFreshWithin))
	n.SubjectKind, n.Origin = SubjectAccount, "sync:github"
	require.Equal(t, UseLead, Use(n, &c, now, CheckFreshWithin))
	n.Status, n.SubjectKind, n.Origin = StatusConfirmed, SubjectAsset, ""
	c.State = CheckUnknown
	require.Equal(t, UseWithheld, Use(n, &c, now, CheckFreshWithin))
	c.State = CheckMissing
	require.Equal(t, UseWithheld, Use(n, &c, now, CheckFreshWithin))
	n.SubjectKind = SubjectAccount
	require.Equal(t, UseVerifyFirst, Use(n, &c, now, CheckFreshWithin))
}
