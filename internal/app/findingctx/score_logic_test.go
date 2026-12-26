package findingctx

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type fakeScoreLogic struct {
	sl  enrichcache.ScoreLogic
	err error
}

func (f fakeScoreLogic) ScoreLogic(context.Context, string) (enrichcache.ScoreLogic, error) {
	return f.sl, f.err
}

// A finding still on an older enrichment logic says so on the detail view
// and in get_finding_context, and a failed read is unknown: never a stale
// verdict shown as freshly scored.
func TestContext_ScoreLogic(t *testing.T) {
	find := fakeFindings{f: finding.Finding{ID: "f1"}}
	for _, tc := range []struct {
		name        string
		reader      ScoreLogicReader
		wantKnown   bool
		wantVersion string
		wantStale   *bool
	}{
		{"stale", fakeScoreLogic{sl: enrichcache.ScoreLogic{Version: "v1", Scored: true, Stale: true}}, true, "v1", new(true)},
		{"current", fakeScoreLogic{sl: enrichcache.ScoreLogic{Version: enrichcache.LogicVersion, Scored: true}}, true, enrichcache.LogicVersion, new(false)},
		{"never scored", fakeScoreLogic{}, true, "", nil},
		{"read failed", fakeScoreLogic{err: errors.New("pg down")}, false, "", nil},
		{"not wired", nil, false, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := svc(find, fakeReason{}, fakeFactors{})
			if tc.reader != nil {
				s.WithScoreLogic(tc.reader)
			}
			fc, err := s.Context(context.Background(), "f1")
			require.NoError(t, err, "a score logic read failure must not fail the detail view")
			require.Equal(t, tc.wantKnown, fc.ScoreLogicKnown)
			resp := ToResponse(fc)
			require.Equal(t, tc.wantKnown, resp.ScoreLogicKnown)
			require.Equal(t, tc.wantVersion, resp.ScoreLogicVersion)
			require.Equal(t, tc.wantStale, resp.ScoreLogicStale)
			raw, err := json.Marshal(resp)
			require.NoError(t, err)
			var wire map[string]any
			require.NoError(t, json.Unmarshal(raw, &wire))
			_, present := wire["score_logic_stale"]
			require.Equal(t, tc.wantStale != nil, present, "an unread version, or no verdict at all, carries no staleness, not \"not stale\"")
		})
	}
}
