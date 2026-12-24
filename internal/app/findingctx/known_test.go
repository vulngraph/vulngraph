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
	tests := []struct {
		name      string
		reason    fakeReason
		wantKnown bool
		wantSet   bool
	}{
		{"decision cached", fakeReason{entry: reasoncache.Entry{ActionClass: "remediate"}}, true, true},
		{"never reasoned", fakeReason{err: reasoncache.ErrNotFound}, true, false},
		{"read failed", fakeReason{err: errors.New("pg blip")}, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewService(find, fakeContext{pack: respond.ContextPack{Finding: find.f}}, tc.reason, fakeFactors{})
			fc, err := s.Context(context.Background(), "f1")
			require.NoError(t, err)
			require.Equal(t, tc.wantKnown, fc.ReasoningKnown)
			require.Equal(t, tc.wantSet, fc.Reasoning != nil)
			require.Equal(t, tc.wantKnown, ToResponse(fc).ReasoningKnown)
		})
	}
}
