package compliance

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// GET /api/compliance is shaped by CoverageResponse, not the domain type, and
// the contract's arrays stay arrays when the domain carries nil slices.
func TestCoverageResponse_MapsEveryFieldAndKeepsListsLists(t *testing.T) {
	cov := Coverage{
		Total: 2, Passing: 1, Failing: 1, Partial: 0, NotAssessed: 0,
		Controls: []Status{
			{Control: Control{ID: "1.1", Title: "Root MFA", CheckIDs: []string{"aws_root_mfa"}, Frameworks: []string{FrameworkCIS}}, State: StatePassing, Passing: true},
			{Control: Control{ID: "1.2", Title: "No checks yet"}, State: StateNotAssessed, StaleClouds: []string{"gcp"}, DeclaredChecks: []string{"gcp-gce-public-ip"}},
		},
		Frameworks: []FrameworkCoverage{{Framework: FrameworkCIS, Total: 2, Passing: 1, NotAssessed: 1}},
		Clouds: []CloudEvidence{
			{Provider: "aws", Connectors: 1, HasInventory: true, EvidenceAsOf: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)},
			{Provider: "gcp", Connectors: 1, HasInventory: true, Stale: true, StaleConnectors: []StaleConnector{
				{ID: "c-gcp", Name: "gcp-prod", Reason: StalePartial, PartialStreak: 4, LastSuccessAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)},
			}},
		},
	}

	raw, err := json.Marshal(NewCoverageResponse(cov))
	require.NoError(t, err)
	require.JSONEq(t, `{
		"total": 2, "passing": 1, "failing": 1, "partial": 0, "not_assessed": 0,
		"controls": [
			{"control": {"id": "1.1", "title": "Root MFA", "check_ids": ["aws_root_mfa"], "frameworks": ["CIS"]}, "state": "passing", "passing": true, "stale_clouds": [], "declared_checks": []},
			{"control": {"id": "1.2", "title": "No checks yet", "check_ids": [], "frameworks": []}, "state": "not_assessed", "passing": false, "stale_clouds": ["gcp"], "declared_checks": ["gcp-gce-public-ip"]}
		],
		"frameworks": [{"framework": "CIS", "total": 2, "passing": 1, "failing": 0, "partial": 0, "not_assessed": 1}],
		"clouds": [
			{"provider": "aws", "connectors": 1, "has_inventory": true, "evidence_as_of": "2026-12-01T00:00:00Z", "stale": false, "stale_connectors": []},
			{"provider": "gcp", "connectors": 1, "has_inventory": true, "evidence_as_of": null, "stale": true, "stale_connectors": [
				{"id": "c-gcp", "name": "gcp-prod", "reason": "partial_streak", "partial_streak": 4, "last_success_at": "2026-12-02T00:00:00Z"}
			]}
		]
	}`, string(raw))

	raw, err = json.Marshal(NewCoverageResponse(Coverage{}))
	require.NoError(t, err)
	require.JSONEq(t, `{"total":0,"passing":0,"failing":0,"partial":0,"not_assessed":0,"controls":[],"frameworks":[],"clouds":[]}`, string(raw))
}
