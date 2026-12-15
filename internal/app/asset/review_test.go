package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReviewRequirementMetadataRoundTrips(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   ReviewRequirement
	}{
		{"required", ReviewRequirement{State: ReviewRequired, Count: 2, CodeOwner: true, Source: ReviewSourceBoth, AdminEnforced: ReviewRequired, DismissesStale: true, RequireLastPush: true, BypassKnown: true}},
		{"required with bypass actors", ReviewRequirement{State: ReviewRequired, Count: 1, Source: ReviewSourceBranchProtection, AdminEnforced: ReviewRequired, BypassCount: 3, BypassKnown: true}},
		{"not required", ReviewRequirement{State: ReviewNotRequired, Source: ReviewSourceNone, AdminEnforced: ReviewUnknown}},
		{"unknown", UnknownReview()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.in, ReviewFromMetadata(tc.in.Metadata()))
		})
	}
}

func TestUnknownReviewWritesOnlyTheState(t *testing.T) {
	require.Equal(t, map[string]string{MetaReviewRequired: "unknown"}, UnknownReview().Metadata())
}

func TestReviewFromMetadataReadsAnythingOddAsUnknown(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"absent":                  nil,
		"empty state":             {MetaReviewRequired: ""},
		"garbled state":           {MetaReviewRequired: "yes"},
		"required without count":  {MetaReviewRequired: "true", MetaCodeownerReview: "false"},
		"required with zero":      {MetaReviewRequired: "true", MetaReviewCount: "0", MetaCodeownerReview: "false"},
		"negative count":          {MetaReviewRequired: "false", MetaReviewCount: "-1", MetaCodeownerReview: "false"},
		"missing code-owner flag": {MetaReviewRequired: "true", MetaReviewCount: "1"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, UnknownReview(), ReviewFromMetadata(m))
		})
	}
}

func TestReviewFromMetadataBypassNotReadIsNotZero(t *testing.T) {
	base := ReviewRequirement{State: ReviewRequired, Count: 1, Source: ReviewSourceRuleset, AdminEnforced: ReviewRequired}.Metadata()
	require.Equal(t, "unknown", base[MetaReviewBypass])
	got := ReviewFromMetadata(base)
	require.False(t, got.BypassKnown, "an unread bypass list must not parse as an empty one")
	delete(base, MetaReviewBypass)
	require.False(t, ReviewFromMetadata(base).BypassKnown, "metadata written before the bypass list was read is unknown")
	base[MetaReviewBypass] = "-1"
	require.False(t, ReviewFromMetadata(base).BypassKnown)
}
