package note

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProposalRepoAndEstateRequireUnlimitedAndEvidence(t *testing.T) {
	for _, tc := range []struct{ kind, id string }{{SubjectRepo, "Acme/Infra"}, {SubjectEstate, EstateSubjectID}} {
		t.Run(tc.kind, func(t *testing.T) {
			proposal := Proposal{Relation: RelationGroundRule, SubjectKind: tc.kind, SubjectID: tc.id,
				Value: json.RawMessage(`{"text":"review changes"}`), Evidence: []Evidence{{EvidenceAsset, "a-1"}}}
			r := newProposalRig()
			_, err := r.svc.Propose(credCtx(t, "scoped", "u1", "111"), proposal)
			require.ErrorIs(t, err, ErrUnresolved)
			require.Empty(t, r.repo.rows)

			_, err = r.svc.Propose(credCtx(t, "unlimited", "u1"), proposal)
			require.NoError(t, err)
			row := r.onlyRow(t)
			require.Equal(t, StatusProposed, row.Status)
			require.Equal(t, UseLead, Use(row, nil, testNow, 0))
			require.True(t, canRead(credCtx(t, "unlimited", "u1"), row, ""))
			require.False(t, canRead(credCtx(t, "other", "u2"), row, ""))

			proposal.Evidence = []Evidence{{EvidenceRun, "run-1"}}
			_, err = r.svc.Propose(credCtx(t, "unlimited", "u1"), proposal)
			require.ErrorIs(t, err, ErrNoEvidence)
			proposal.Evidence = []Evidence{{EvidenceAsset, "missing"}}
			_, err = r.svc.Propose(credCtx(t, "unlimited", "u1"), proposal)
			require.ErrorIs(t, err, ErrUnresolved)
		})
	}

	for _, tc := range []struct{ kind, id string }{{SubjectRepo, "invalid"}, {SubjectRepo, "org/"}, {SubjectEstate, "not-estate"}} {
		r := newProposalRig()
		_, err := r.svc.Propose(credCtx(t, "key", "u1"), Proposal{Relation: RelationGroundRule, SubjectKind: tc.kind, SubjectID: tc.id,
			Value: json.RawMessage(`{"text":"review changes"}`), Evidence: []Evidence{{EvidenceAsset, "a-1"}}})
		require.Error(t, err)
		require.Empty(t, r.repo.rows)
	}
}
