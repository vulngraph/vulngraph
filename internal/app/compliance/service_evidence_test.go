package compliance

import (
	"context"
	"encoding/csv"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/checks/frameworks"
)

// syncedAt is a last successful sync well inside connector.DefaultStaleAfter.
var syncedAt = time.Now().Add(-time.Hour).UTC().Truncate(time.Second)

type fakeConnectors struct {
	conns []connector.Connector
	err   error
	lists atomic.Int32
}

func (f *fakeConnectors) List(context.Context, bool) ([]connector.Connector, error) {
	f.lists.Add(1)
	return f.conns, f.err
}

// One compliance read lists the connectors once and shares the list between
// the inventory sweep cutoffs and the clouds' health: it was read up to three
// times per call.
func TestComplianceReadsListConnectorsOnce(t *testing.T) {
	conns := freshAWS()
	svc := NewService(fakeFindings{}, &fakeInventory{}, checks.Default(), conns).WithRequirements(serviceCatalog(), &fakeOpen{})
	_, err := svc.Compute(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, conns.lists.Load(), "Compute")
	conns.lists.Store(0)
	_, err = svc.Frameworks(context.Background())
	require.NoError(t, err)
	require.EqualValues(t, 1, conns.lists.Load(), "Frameworks")
}

func conn(typ connector.Type, success *time.Time) connector.Connector {
	return connector.Connector{Type: typ, Enabled: true, CreatedAt: syncedAt.Add(-48 * time.Hour), LastSuccessAt: success}
}

func freshAWS() *fakeConnectors {
	return &fakeConnectors{conns: []connector.Connector{conn(connector.TypeAWS, &syncedAt)}}
}

// freshFor is one recently synced connector per provider the samples hold
// (each collecting connector type is named for its provider), so the evidence
// is current and only the inventory decides what was assessed.
func freshFor(samples []asset.Asset) *fakeConnectors {
	seen := map[asset.Provider]bool{}
	out := &fakeConnectors{}
	for _, a := range samples {
		if !seen[a.Provider] {
			seen[a.Provider] = true
			out.conns = append(out.conns, conn(connector.Type(a.Provider), &syncedAt))
		}
	}
	return out
}

func TestCloudEvidence(t *testing.T) {
	now := syncedAt.Add(time.Hour)
	old := now.Add(-3 * connector.DefaultStaleAfter)
	older := syncedAt.Add(-time.Hour)
	partial := conn(connector.TypeGCP, &syncedAt)
	partial.PartialStreak = connector.DefaultPartialStreakThreshold
	disabled := conn(connector.TypeKubernetes, nil)
	disabled.Enabled = false

	got := cloudEvidence([]connector.Connector{
		conn(connector.TypeAWS, &syncedAt), conn(connector.TypeAWS, &older), // fresh; as-of is the oldest
		conn(connector.TypeAzure, &old), // stale: no success within DefaultStaleAfter
		partial,                         // keeps finishing Partial
		conn(connector.TypeAWSOrg, nil), // manages accounts, collects nothing
		disabled,                        // not configured as far as evidence goes
	}, map[string]bool{"aws": true, "azure": true, "gcp": true, "kubernetes": true}, now)

	require.Equal(t, CloudEvidence{Provider: "aws", Connectors: 2, HasInventory: true, EvidenceAsOf: older}, got["aws"])
	require.True(t, got["azure"].Stale)
	require.True(t, got["gcp"].Stale, "a partially failing connector cannot vouch for its cloud")
	require.Equal(t, CloudEvidence{Provider: "kubernetes", HasInventory: true, Stale: true, StaleReason: StaleNoConnector}, got["kubernetes"],
		"inventory no enabled connector refreshes is stale")
	require.Equal(t, []StaleConnector{{Reason: StalePartial, PartialStreak: connector.DefaultPartialStreakThreshold, LastSuccessAt: syncedAt}},
		got["gcp"].StaleConnectors, "the stale cloud names the connector and why")
	require.Equal(t, StaleNoRecentSuccess, got["azure"].StaleConnectors[0].Reason)

	// A partial streak whose latest sync then failed says so, with when it ran:
	// last_success_at is the older partial sync, never the latest.
	failing := partial
	attempted := syncedAt.Add(30 * time.Minute)
	failing.SyncStatus, failing.SyncError, failing.LastSyncedAt = connector.SyncError, "write window ran out", &attempted
	require.Equal(t, []StaleConnector{{Reason: StalePartial, PartialStreak: connector.DefaultPartialStreakThreshold, LastSuccessAt: syncedAt,
		LatestFailed: true, LastAttemptAt: attempted, Note: "write window ran out"}},
		cloudEvidence([]connector.Connector{failing}, map[string]bool{"gcp": true}, now)["gcp"].StaleConnectors)

	never := cloudEvidence([]connector.Connector{conn(connector.TypeAWS, &syncedAt), conn(connector.TypeAWS, nil)},
		map[string]bool{"aws": true}, now)["aws"]
	require.True(t, never.Stale, "one account that never synced makes the cloud stale")

	ociPartial := conn(connector.TypeOCI, &syncedAt)
	ociPartial.PartialStreak = connector.DefaultPartialStreakThreshold
	require.Equal(t, CloudEvidence{Provider: "oci", Connectors: 1, HasInventory: true, EvidenceAsOf: syncedAt},
		cloudEvidence([]connector.Connector{conn(connector.TypeOCI, &syncedAt)}, map[string]bool{"oci": true}, now)["oci"], "a healthy Oracle Cloud connector vouches for its inventory")
	require.True(t, cloudEvidence([]connector.Connector{conn(connector.TypeOCI, nil)}, map[string]bool{"oci": true}, now)["oci"].Stale, "a never-synced Oracle Cloud connector is stale")
	require.True(t, cloudEvidence([]connector.Connector{ociPartial}, map[string]bool{"oci": true}, now)["oci"].Stale, "a repeatedly partial Oracle Cloud connector cannot vouch")
	require.Equal(t, CloudEvidence{Provider: "oci", Connectors: 1, EvidenceAsOf: syncedAt, Stale: true, StaleReason: StaleNoInventory},
		cloudEvidence([]connector.Connector{conn(connector.TypeOCI, &syncedAt)}, nil, now)["oci"], "a configured Oracle Cloud connector with no inventory is in scope and stale")
	require.True(t, never.EvidenceAsOf.IsZero(), "and its evidence age unknown, not the other account's date")

	gh := cloudEvidence([]connector.Connector{conn(connector.TypeGitHub, &syncedAt), conn(connector.TypeCloudflare, &syncedAt)},
		map[string]bool{"github": true, "cloudflare": true}, now)
	require.False(t, gh["github"].Stale, "a synced GitHub connector vouches for its inventory")
	require.False(t, gh["cloudflare"].Stale, "a synced Cloudflare connector vouches for its inventory")
	idp := cloudEvidence([]connector.Connector{conn(connector.TypeGoogleWorkspace, &syncedAt), conn(connector.TypeOkta, &syncedAt)},
		map[string]bool{"google": true, "okta": true}, now)
	require.Equal(t, CloudEvidence{Provider: "google", Connectors: 1, HasInventory: true, EvidenceAsOf: syncedAt}, idp["google"],
		"a synced Google Workspace connector vouches for the human identities google-user-no-2sv reads")
	require.Equal(t, CloudEvidence{Provider: "okta", Connectors: 1, HasInventory: true, EvidenceAsOf: syncedAt}, idp["okta"],
		"a synced Okta connector vouches for its inventory")
	require.True(t, cloudEvidence([]connector.Connector{conn(connector.TypeGoogleWorkspace, nil)}, map[string]bool{"google": true}, now)["google"].Stale,
		"a never-synced Google Workspace connector is stale")
	demo := cloudEvidence([]connector.Connector{conn(connector.TypeDemo, &syncedAt)}, map[string]bool{"aws": true, "github": true}, now)
	require.Equal(t, CloudEvidence{Provider: "aws", Connectors: 1, HasInventory: true, EvidenceAsOf: syncedAt}, demo["aws"])
	require.Equal(t, CloudEvidence{Provider: "github", Connectors: 1, HasInventory: true, EvidenceAsOf: syncedAt}, demo["github"],
		"the demo connector refreshes both clouds it collects")

	empty := cloudEvidence([]connector.Connector{conn(connector.TypeAzure, &syncedAt)}, nil, now)["azure"]
	require.Equal(t, CloudEvidence{Provider: "azure", Connectors: 1, EvidenceAsOf: syncedAt, Stale: true, StaleReason: StaleNoInventory}, empty,
		"a connector that produced no inventory is in scope and stale")
}

func TestRollupEvidenceGaps(t *testing.T) {
	ix := frameworks.NewIndex(rollupMatrices())
	req := frameworks.Requirement{ID: "R", Title: "t", Controls: []string{"aws-b/covered", "az-b/missing"}}

	est := rollupEstate()
	est.clouds["azure"] = CloudEvidence{Provider: "azure", Connectors: 1, Stale: true}
	st := rollupRequirement(req, ix, est)
	require.Equal(t, RequirementUnknown, st.State, "a configured cloud with no assets is in scope, not out of scope")
	require.Equal(t, []string{"az-b/missing"}, st.EvidenceGaps)
	require.True(t, st.EvidenceAsOf.IsZero(), "a cloud that never synced makes the evidence age unknown")

	est = rollupEstate()
	ce := est.clouds["aws"]
	ce.Stale = true
	est.clouds["aws"] = ce
	st = rollupRequirement(frameworks.Requirement{ID: "R", Title: "t", Controls: []string{"aws-b/covered"}}, ix, est)
	require.Equal(t, RequirementUnknown, st.State, "stale evidence is not a pass")
	require.Equal(t, []string{"aws-b/covered"}, st.EvidenceGaps)

	st = rollupRequirement(frameworks.Requirement{ID: "R", Title: "t", Controls: []string{"aws-b/covered"}}, ix, rollupEstate())
	require.Equal(t, RequirementPassing, st.State)
	require.Equal(t, syncedAt, st.EvidenceAsOf)
}

func TestFrameworkRollupConnectorWithoutAssets(t *testing.T) {
	svc := NewService(fakeFindings{}, &fakeInventory{}, checks.Default(), freshAWS()).
		WithRequirements(serviceCatalog(), &fakeOpen{})
	fs, err := svc.Framework(context.Background(), "fw")
	require.NoError(t, err)
	require.Equal(t, []CloudEvidence{{Provider: "aws", Connectors: 1, EvidenceAsOf: syncedAt, Stale: true, StaleReason: StaleNoInventory}}, fs.Clouds)
	require.Equal(t, RequirementUnknown, fs.Requirements[0].State)
	require.Equal(t, []string{"aws-b/s3"}, fs.Requirements[0].EvidenceGaps)

	svc = NewService(fakeFindings{}, &fakeInventory{}, checks.Default(), &fakeConnectors{err: errors.New("pg down")}).
		WithRequirements(serviceCatalog(), &fakeOpen{})
	_, err = svc.Frameworks(context.Background())
	require.ErrorContains(t, err, "pg down", "an unread connector list is an error, never 'no clouds in scope'")
}

func TestExportUnmeasuredResourcesAreNotZero(t *testing.T) {
	open := &fakeOpen{byCheck: map[string][]string{}} // ec2IP fails on findings that name no resource
	svc := requirementService(t, []string{ec2IP}, []asset.Asset{evaluableSample(t, s3Public), evaluableSample(t, ec2IP)}, open)
	fs, err := svc.ExportFramework(context.Background(), "fw")
	require.NoError(t, err)
	require.False(t, fs.Requirements[1].FailingResourcesKnown)
	require.True(t, fs.Requirements[0].FailingResourcesKnown, "a requirement with no failing check measured zero")

	req := httptest.NewRequest(http.MethodGet, "/api/compliance/frameworks/fw/export", nil)
	req.SetPathValue("id", "fw")
	rec := httptest.NewRecorder()
	NewHandler(svc).ExportFramework(rec, req)
	rows, err := csv.NewReader(rec.Body).ReadAll()
	require.NoError(t, err)
	resources, asOf := slices.Index(exportHeader, "failing_resources"), slices.Index(exportHeader, "evidence_as_of")
	require.Equal(t, "n/a", rows[2][resources])
	require.Equal(t, "0", rows[1][resources])
	require.Equal(t, syncedAt.Format(time.RFC3339), rows[1][asOf])
}
