package govern

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func TestQueueSummaryMatchesQueue(t *testing.T) {
	for _, n := range []int{20, pendingScanLimit + 250} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			pending, finds := openDecisions(n)
			for i, e := range pending.entries {
				f := finds.byID[e.FindingID]
				f.CheckID = fmt.Sprintf("check-%d", i%7)
				f.Title = fmt.Sprintf("Family: %d", i%7)
				if i%11 == 0 {
					f.ResolvedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
				}
				if i%13 == 0 {
					f.Type = "threat"
				}
				if i%5 == 0 {
					f.ScoreBand = "high"
				}
				finds.byID[e.FindingID] = f
				pending.entries[i].SafetyBand = []string{"safe", "caution", "risky"}[i%3]
				if i%4 == 0 {
					pending.entries[i].ActionClass = "modify"
				}
			}
			pending.entries[1].Fingerprint = "decided"
			verdicts := &fakeVerdicts{resolved: map[string]string{"f1": "decided"}}
			s := svc(verdicts, pending, finds, &fakeOutcomes{}, &fakeAudit{}).
				WithSupersessions(fakeSupersessions{superseded: map[string]bool{"f2": true}})
			s.WithPolicy(fakePolicy{snap: PolicySnapshot{ActionRules: map[string]string{"observe": "disabled"}}})
			q, err := s.Queue(context.Background(), "")
			require.NoError(t, err)
			got, err := s.QueueSummary(context.Background())
			require.NoError(t, err)
			require.Equal(t, SummarizeQueue(q.Items), got.QueueSummary)
			require.Equal(t, q.Truncated(), got.Truncated)
			require.Equal(t, q.DecisionsRead, got.DecisionsRead)
			require.Equal(t, q.DecisionsTotal, got.DecisionsTotal)
			if n > pendingScanLimit {
				require.True(t, got.Truncated)
			}
		})
	}
}

type narrowSummaryFindings struct {
	fakeFindings
	err         error
	narrowCalls int
}

func (f *narrowSummaryFindings) QueueSummaryByIDs(ctx context.Context, ids []string) ([]finding.Finding, error) {
	f.narrowCalls++
	if f.err != nil {
		return nil, f.err
	}
	return f.ByIDs(ctx, ids)
}

func TestQueueSummaryUsesNarrowReadAndPropagatesFailure(t *testing.T) {
	pending, finds := openDecisions(1)
	narrow := &narrowSummaryFindings{fakeFindings: finds}
	s := svc(&fakeVerdicts{}, pending, narrow, &fakeOutcomes{}, &fakeAudit{})
	got, err := s.QueueSummary(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, narrow.narrowCalls)
	require.Equal(t, 1, got.Proposals)
	narrow.err = errors.New("unavailable")
	_, err = s.QueueSummary(context.Background())
	require.ErrorContains(t, err, "unavailable")
}
