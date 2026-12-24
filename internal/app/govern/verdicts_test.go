package govern

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// The cases live beside the frontend's queue grouping and its test
// (queue.test.tsx), since the frontend build sees only frontend/: the server's
// count and the Decisions page's grouping read the same cases, so Home's number
// cannot drift from the page it links to.
const sharedVerdictCases = "../../../frontend/src/components/queueVerdicts.cases.json"

func TestSummarizeQueue_SharedCases(t *testing.T) {
	raw, err := os.ReadFile(sharedVerdictCases)
	require.NoError(t, err)
	var cases []struct {
		Name  string `json:"name"`
		Items []struct {
			CheckID     string `json:"check_id"`
			Title       string `json:"title"`
			ActionClass string `json:"action_class"`
			SafetyBand  string `json:"safety_band"`
		} `json:"items"`
		Verdicts int `json:"verdicts"`
	}
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.NotEmpty(t, cases)
	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			items := make([]QueueItem, len(tc.Items))
			for i, it := range tc.Items {
				items[i] = QueueItem{CheckID: it.CheckID, Title: it.Title, ActionClass: it.ActionClass, SafetyBand: it.SafetyBand}
			}
			got := SummarizeQueue(items)
			require.Equal(t, QueueSummary{Proposals: len(items), Verdicts: tc.Verdicts}, got)
			require.LessOrEqual(t, got.Verdicts, got.Proposals)
		})
	}
}
