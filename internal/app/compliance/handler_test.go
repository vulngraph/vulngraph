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
		Total: 4, Passing: 1, Failing: 1, Partial: 0, NotAssessed: 1, OutOfScope: 1,
		Controls: []Status{
			{Control: Control{ID: "1.1", Title: "Root MFA", CheckIDs: []string{"aws_root_mfa"}, Frameworks: []string{FrameworkCIS}}, State: StatePassing, Passing: true},
			{Control: Control{ID: "1.2", Title: "No checks yet"}, State: StateNotAssessed, StaleClouds: []string{"gcp"}, DeclaredChecks: []string{"gcp-gce-public-ip"},
				UnassessedChecks: []UnassessedCheck{{CheckID: "gcp-gce-public-ip", Reason: GapStaleCloud, Cloud: "gcp", ResourceType: "gce_instance"},
					{CheckID: "gcp-gcs-public-bucket", Reason: GapMissingEvidence, Cloud: "gcp", ResourceType: "gcs_bucket", EvidenceKeys: []string{"public_access"},
						Assets: 12, AssetIDs: []string{"b-1", "b-2"}},
					{CheckID: "gcp-gcs-uniform-access", Reason: GapUnreadRegions, Cloud: "gcp", ResourceType: "gcs_bucket",
						Assets: 2, AssetIDs: []string{"b-3", "b-4"}, Regions: []string{"europe-west1"}}}},
			{Control: Control{ID: "1.3", Title: "Public IPs", CheckIDs: []string{"a", "b"}}, State: StateFailing,
				FailingChecks: []FailingCheck{
					{CheckID: "a", Title: "A", CatalogSeverity: "high", Remediation: "fix a", Resources: 3, ResourcesKnown: true, Intended: 1,
						Graded: &GradedFindings{Findings: 4, BySeverity: map[string]int{"medium": 3, "high": 1}, ByScoreBand: map[string]int{"monitor": 4}, MaxSeverity: "high"}},
					{CheckID: "b", Title: "B", CatalogSeverity: "low"},
				}, FailingResources: 3, IntendedResources: 1, Exceptions: []Exception{
					{ControlID: "1.3", CheckID: "a", ResourceID: "r9", Reason: "ingress", CreatedBy: "a@x", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)},
				}},
			{Control: Control{ID: "1.4", Title: "Azure only", CheckIDs: []string{"az"}}, State: StateOutOfScope},
		},
		Frameworks: []FrameworkCoverage{{Framework: FrameworkCIS, Total: 2, Passing: 1, NotAssessed: 1, OutOfScope: 0}},
		Clouds: []CloudEvidence{
			{Provider: "aws", Connectors: 1, HasInventory: true, EvidenceAsOf: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
				ExcludedRegions: []ExcludedRegion{{ConnectorID: "c-aws", ConnectorName: "aws-prod", Region: "me-south-1", Reason: ExcludedUnreachable}}},
			{Provider: "gcp", Connectors: 1, HasInventory: true, Stale: true, StaleConnectors: []StaleConnector{
				{ID: "c-gcp", Name: "gcp-prod", Reason: StalePartial, PartialStreak: 4, Note: "us-east-1 not read", LastSuccessAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
					LatestFailed: true, LastAttemptAt: time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)},
			}},
		},
	}

	raw, err := json.Marshal(NewCoverageResponse(cov, true))
	require.NoError(t, err)
	require.JSONEq(t, `{
		"total": 4, "passing": 1, "failing": 1, "partial": 0, "not_assessed": 1, "out_of_scope": 1,
		"controls": [
			{"control": {"id": "1.1", "title": "Root MFA", "check_ids": ["aws_root_mfa"], "frameworks": ["CIS"]}, "state": "passing", "passing": true, "stale_clouds": [], "declared_checks": [], "failing_checks": [], "failing_resources": null, "exceptions": [], "intended_resources": 0, "unassessed_checks": []},
			{"control": {"id": "1.2", "title": "No checks yet", "check_ids": [], "frameworks": []}, "state": "not_assessed", "passing": false, "stale_clouds": ["gcp"], "declared_checks": ["gcp-gce-public-ip"], "failing_checks": [], "failing_resources": null, "exceptions": [], "intended_resources": 0, "unassessed_checks": [{"check_id": "gcp-gce-public-ip", "reason": "stale_cloud", "cloud": "gcp", "resource_type": "gce_instance", "evidence_keys": [], "assets": 0, "asset_ids": [], "regions": []},
				{"check_id": "gcp-gcs-public-bucket", "reason": "missing_evidence", "cloud": "gcp", "resource_type": "gcs_bucket", "evidence_keys": ["public_access"], "assets": 12, "asset_ids": ["b-1", "b-2"], "regions": []},
				{"check_id": "gcp-gcs-uniform-access", "reason": "unread_regions", "cloud": "gcp", "resource_type": "gcs_bucket", "evidence_keys": [], "assets": 2, "asset_ids": ["b-3", "b-4"], "regions": ["europe-west1"]}]},
			{"control": {"id": "1.3", "title": "Public IPs", "check_ids": ["a", "b"], "frameworks": []}, "state": "failing", "passing": false, "stale_clouds": [], "declared_checks": [],
				"failing_checks": [
					{"check_id": "a", "title": "A", "catalog_severity": "high", "severity": "high", "remediation": "fix a", "resources": 3, "intended": 1,
						"graded": {"findings": 4, "by_severity": {"medium": 3, "high": 1}, "by_score_band": {"monitor": 4}, "unscored": 0, "max_severity": "high"}},
					{"check_id": "b", "title": "B", "catalog_severity": "low", "severity": "low", "graded": null, "remediation": "", "resources": null, "intended": 0}
				], "failing_resources": null, "intended_resources": 1, "unassessed_checks": [], "exceptions": [
					{"control_id": "1.3", "check_id": "a", "resource_id": "r9", "reason": "ingress", "created_by": "a@x", "created_at": "2026-12-01T00:00:00Z", "expires_at": "2027-03-01T00:00:00Z"}
				]},
			{"control": {"id": "1.4", "title": "Azure only", "check_ids": ["az"], "frameworks": []}, "state": "out_of_scope", "passing": false, "stale_clouds": [], "declared_checks": [], "failing_checks": [], "failing_resources": null, "exceptions": [], "intended_resources": 0, "unassessed_checks": []}
		],
		"frameworks": [{"framework": "CIS", "total": 2, "passing": 1, "failing": 0, "partial": 0, "not_assessed": 1, "out_of_scope": 0}],
		"clouds": [
			{"provider": "aws", "connectors": 1, "has_inventory": true, "evidence_as_of": "2026-12-01T00:00:00Z", "stale": false, "stale_connectors": [],
				"excluded_regions": [{"connector_id": "c-aws", "connector_name": "aws-prod", "region": "me-south-1", "reason": "unreachable"}]},
			{"provider": "gcp", "connectors": 1, "has_inventory": true, "evidence_as_of": null, "stale": true, "stale_connectors": [
				{"id": "c-gcp", "name": "gcp-prod", "reason": "partial_streak", "partial_streak": 4, "last_success_at": "2026-12-02T00:00:00Z", "latest_sync_failed": true, "last_attempt_at": "2026-12-03T00:00:00Z", "note": "us-east-1 not read"}
			], "excluded_regions": []}
		]
	}`, string(raw))

	// Who made an exception is a person's email: only a signed-in session sees it.
	raw, err = json.Marshal(NewCoverageResponse(cov, false))
	require.NoError(t, err)
	require.NotContains(t, string(raw), "a@x")
	require.NotContains(t, string(raw), "created_by")

	raw, err = json.Marshal(NewCoverageResponse(Coverage{}, false))
	require.NoError(t, err)
	require.JSONEq(t, `{"total":0,"passing":0,"failing":0,"partial":0,"not_assessed":0,"out_of_scope":0,"controls":[],"frameworks":[],"clouds":[]}`, string(raw))
}
