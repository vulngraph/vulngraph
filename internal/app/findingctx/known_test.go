package findingctx

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

type errFactors struct {
	factors []enrich.Factor
	err     error
}

func (f errFactors) FactorsAsOf(context.Context, string) ([]enrich.Factor, time.Time, error) {
	return f.factors, time.Time{}, f.err
}

func TestContext_FactorsKnownFollowsTheRead(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	tests := []struct {
		name      string
		fac       errFactors
		wantKnown bool
		wantLen   int
	}{
		{"read with data", errFactors{factors: []enrich.Factor{{Source: "kev", Points: 30}}}, true, 1},
		{"read, none recorded", errFactors{}, true, 0},
		{"read failed", errFactors{factors: []enrich.Factor{{Source: "stale"}}, err: errors.New("ch down")}, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewService(find, fakeContext{pack: respond.ContextPack{Finding: find.f}}, fakeReason{err: reasoncache.ErrNotFound}, tc.fac)
			fc, err := s.Context(context.Background(), "f1")
			require.NoError(t, err)
			require.Equal(t, tc.wantKnown, fc.FactorsKnown)
			require.Len(t, fc.Factors, tc.wantLen, "a failed read carries no data")
			require.Equal(t, tc.wantKnown, ToResponse(fc).FactorsKnown)
		})
	}
}

func TestContext_ReasoningKnownFollowsTheRead(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	// reasoning_known is true only beside a decision: a top KEV finding the
	// reasoner had not reached read reasoning_known true with no reasoning.
	tests := []struct {
		name       string
		reason     fakeReason
		wantKnown  bool
		wantStatus string
	}{
		{"decision cached", fakeReason{entry: reasoncache.Entry{ActionClass: "remediate"}}, true, ReasoningReasoned},
		{"never reasoned", fakeReason{err: reasoncache.ErrNotFound}, false, ReasoningNotYet},
		{"a cache row with no decision", fakeReason{entry: reasoncache.Entry{FindingID: "f1"}}, false, ReasoningNotYet},
		{"read failed", fakeReason{err: errors.New("pg blip")}, false, ReasoningUnread},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewService(find, fakeContext{pack: respond.ContextPack{Finding: find.f}}, tc.reason, fakeFactors{})
			fc, err := s.Context(context.Background(), "f1")
			require.NoError(t, err)
			require.Equal(t, tc.wantKnown, fc.ReasoningKnown)
			require.Equal(t, tc.wantKnown, fc.Reasoning != nil, "known exactly when a decision is shown")
			resp := ToResponse(fc)
			require.Equal(t, tc.wantKnown, resp.ReasoningKnown)
			require.Equal(t, tc.wantStatus, resp.ReasoningStatus)
		})
	}
}
