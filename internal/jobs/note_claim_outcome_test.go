package jobs

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
)

type fakeClaimFindings struct {
	byAsset map[string][]finding.Finding
	err     error
	reads   int
}

func (f *fakeClaimFindings) ByResourceIDs(_ context.Context, ids []string) ([]finding.Finding, error) {
	f.reads++
	if f.err != nil {
		return nil, f.err
	}
	return f.byAsset[ids[0]], nil
}

func asset49h(id string) asset.Asset {
	return asset.Asset{ID: id, LastSeen: recheckNow.Add(-49 * time.Hour)}
}

var attestedAt = recheckNow.Add(-72 * time.Hour)

// attested is a person-confirmed deploys_from claim on a-1.
func attested(id string) note.Note {
	c := claimOn(id, "a-1")
	c.Status, c.AuthorKind, c.CreatedAt = note.StatusConfirmed, note.AuthorPerson, attestedAt
	return c
}

func fixedFinding(resolvedAt time.Time) finding.Finding {
	return finding.Finding{ID: "f", ResourceID: "a-1", ResolvedAt: resolvedAt, ResolutionReason: finding.ReasonFixed}
}

type outcomeRig struct {
	w      *NoteClaimRecheckWorker
	store  *fakeClaimStore
	assets *fakeClaimAssets
	fs     *fakeClaimFindings
}

func newOutcomeRig(c note.Note, fs ...finding.Finding) *outcomeRig {
	w, store, assets := newRecheckFixture()
	store.claims = []note.Note{c}
	assets.assets["a-1"] = liveAsset("a-1")
	assets.fixes["a-1"] = fixAt("acme/infra")
	findings := &fakeClaimFindings{byAsset: map[string][]finding.Finding{"a-1": fs}}
	w.findings = findings
	return &outcomeRig{w: w, store: store, assets: assets, fs: findings}
}

func TestNoteClaimRecheck_OutcomeVerification(t *testing.T) {
	fixed := recheckNow.Add(-24 * time.Hour)

	t.Run("an attested claim the evidence confirms, with a fix after the attestation, is verified by outcome", func(t *testing.T) {
		r := newOutcomeRig(attested("c1"), fixedFinding(fixed))
		require.NoError(t, recheck(t, r.w))
		require.Equal(t, note.CheckFresh, r.store.checks["c1"].State)
		require.Equal(t, fixed, r.store.outcomes["c1"])
	})
	t.Run("the newest qualifying fix is the one recorded", func(t *testing.T) {
		r := newOutcomeRig(attested("c1"), fixedFinding(fixed.Add(-time.Hour)), fixedFinding(fixed), fixedFinding(fixed.Add(-2*time.Hour)))
		require.NoError(t, recheck(t, r.w))
		require.Equal(t, fixed, r.store.outcomes["c1"])
	})
	t.Run("a fix the claim already records is not recorded again", func(t *testing.T) {
		c := attested("c1")
		c.VerifiedByOutcomeAt = fixed
		r := newOutcomeRig(c, fixedFinding(fixed))
		require.NoError(t, recheck(t, r.w))
		require.Empty(t, r.store.outcomes)
	})
	t.Run("a fix after the one the claim records is", func(t *testing.T) {
		c := attested("c1")
		c.VerifiedByOutcomeAt = fixed.Add(-time.Hour)
		r := newOutcomeRig(c, fixedFinding(fixed))
		require.NoError(t, recheck(t, r.w))
		require.Equal(t, fixed, r.store.outcomes["c1"])
	})

	notVerified := []struct {
		name  string
		claim func() note.Note
		fs    []finding.Finding
		setup func(*outcomeRig)
	}{
		{"a fix before the claim was attested", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(attestedAt.Add(-time.Hour))}, nil},
		{"a fix at the instant it was attested", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(attestedAt)}, nil},
		{"a fix stamped in the future", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(recheckNow.Add(time.Hour))}, nil},
		{"a finding resolved by deletion", func() note.Note { return attested("c1") }, []finding.Finding{{ResolvedAt: fixed, ResolutionReason: finding.ReasonResourceGone}}, nil},
		{"a finding a person closed", func() note.Note { return attested("c1") }, []finding.Finding{{ResolvedAt: fixed, ResolutionReason: finding.ReasonManual}}, nil},
		{"a finding the provider closed", func() note.Note { return attested("c1") }, []finding.Finding{{ResolvedAt: fixed, ResolutionReason: finding.ReasonProviderClosed}}, nil},
		{"a finding resolved for no recorded reason", func() note.Note { return attested("c1") }, []finding.Finding{{ResolvedAt: fixed}}, nil},
		{"an open finding", func() note.Note { return attested("c1") }, []finding.Finding{{ResolutionReason: finding.ReasonFixed}}, nil},
		{"no findings", func() note.Note { return attested("c1") }, nil, nil},
		{"a proposal", func() note.Note {
			c := attested("c1")
			c.Status, c.AuthorKind = note.StatusProposed, note.AuthorAgent
			return c
		}, []finding.Finding{fixedFinding(fixed)}, nil},
		{"an agent's proposal with a stray confirmation time", func() note.Note {
			c := attested("c1")
			c.Status, c.AuthorKind, c.ConfirmedAt = note.StatusProposed, note.AuthorAgent, attestedAt
			return c
		}, []finding.Finding{fixedFinding(fixed)}, nil},
		{"an account claim", func() note.Note {
			c := attested("c1")
			c.SubjectKind, c.SubjectID = note.SubjectAccount, "111"
			return c
		}, []finding.Finding{fixedFinding(fixed)}, nil},
		{"an accountable_team claim", func() note.Note {
			c := teamClaim("c1", note.RelationAccountableTeam, `{"team":"payments"}`)
			c.Status, c.AuthorKind, c.CreatedAt = note.StatusConfirmed, note.AuthorPerson, attestedAt
			return c
		}, []finding.Finding{fixedFinding(fixed)}, nil},
		{"evidence that disagrees", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(fixed)},
			func(r *outcomeRig) { r.assets.fixes["a-1"] = fixAt("acme/moved") }},
		{"evidence that cannot be read", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(fixed)},
			func(r *outcomeRig) { r.assets.fixErr["a-1"] = errors.New("ch down") }},
		{"an asset that is gone", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(fixed)},
			func(r *outcomeRig) { delete(r.assets.assets, "a-1") }},
		{"an asset not seen recently", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(fixed)},
			func(r *outcomeRig) { r.assets.assets["a-1"] = asset49h("a-1") }},
		{"findings that cannot be read", func() note.Note { return attested("c1") }, []finding.Finding{fixedFinding(fixed)},
			func(r *outcomeRig) { r.fs.err = errors.New("ch down") }},
	}
	for _, tc := range notVerified {
		t.Run("not verified: "+tc.name, func(t *testing.T) {
			r := newOutcomeRig(tc.claim(), tc.fs...)
			if tc.setup != nil {
				tc.setup(r)
			}
			require.NoError(t, recheck(t, r.w))
			require.Empty(t, r.store.outcomes)
		})
	}

	t.Run("a failed record does not fail the run", func(t *testing.T) {
		r := newOutcomeRig(attested("c1"), fixedFinding(fixed))
		r.store.outcomeErr = errors.New("pg down")
		require.NoError(t, recheck(t, r.w))
		require.Equal(t, note.CheckFresh, r.store.checks["c1"].State)
	})
	t.Run("no findings source leaves the claim unverified", func(t *testing.T) {
		r := newOutcomeRig(attested("c1"), fixedFinding(fixed))
		r.w.findings = nil
		require.NoError(t, recheck(t, r.w))
		require.Empty(t, r.store.outcomes)
	})
	t.Run("claims on one asset share one findings read", func(t *testing.T) {
		r := newOutcomeRig(attested("c1"), fixedFinding(fixed))
		r.store.claims = append(r.store.claims, attested("c2"))
		require.NoError(t, recheck(t, r.w))
		require.Len(t, r.store.outcomes, 2)
		require.Equal(t, 1, r.fs.reads)
	})
	t.Run("recording an outcome never writes a check state of its own", func(t *testing.T) {
		r := newOutcomeRig(attested("c1"), fixedFinding(fixed))
		require.NoError(t, recheck(t, r.w))
		require.Equal(t, note.CheckFresh, r.store.checks["c1"].State)
		require.Contains(t, r.store.checks["c1"].Reason, "declared repo", "the check reason is the evidence's, not the outcome's")
	})
}
