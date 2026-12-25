package compliance

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// TestCompute_UnassessedChecksSayWhatIsMissing: a control that cannot pass
// names, per check, what is missing: no asset of the type, the evidence keys a
// live asset lacks, or a stale cloud, so a person knows what to fix.
func TestCompute_UnassessedChecksSayWhatIsMissing(t *testing.T) {
	full := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}
	blind := asset.Asset{Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{"public": "false", "bpa_all_enabled": "true"}}
	reasons := func(samples []asset.Asset, conns *fakeConnectors) map[string]UnassessedCheck {
		t.Helper()
		cov, err := NewService(fakeFindings{}, &fakeInventory{samples: samples}, checks.Default(), conns).Compute(context.Background())
		require.NoError(t, err)
		out := map[string]UnassessedCheck{}
		for _, u := range statusOf(t, cov, "CIS-AWS-2.1").UnassessedChecks {
			out[u.CheckID] = u
		}
		return out
	}

	require.Empty(t, reasons([]asset.Asset{full}, freshAWS()), "a passing control has nothing missing")

	got := reasons([]asset.Asset{blind}, freshAWS())
	require.NotContains(t, got, "aws-s3-public-bucket", "the check that read its evidence is not listed")
	require.Equal(t, GapMissingEvidence, got["aws-s3-public-read"].Reason)
	require.Equal(t, "s3_bucket", got["aws-s3-public-read"].ResourceType)
	require.NotEmpty(t, got["aws-s3-public-read"].EvidenceKeys)

	got = reasons(nil, freshAWS())
	require.Equal(t, GapNoAssets, got["aws-s3-public-bucket"].Reason)
	require.Empty(t, got["aws-s3-public-bucket"].EvidenceKeys)

	partial := conn(connector.TypeAWS, &syncedAt)
	partial.PartialStreak, partial.SyncError = 5, "bedrock agentcore service not fully read (il-central-1): access denied"
	got = reasons([]asset.Asset{full}, &fakeConnectors{conns: []connector.Connector{partial}})
	require.Equal(t, GapStaleCloud, got["aws-s3-public-bucket"].Reason)
	require.Equal(t, "aws", got["aws-s3-public-bucket"].Cloud)

	ce := cloudEvidence([]connector.Connector{partial}, map[string]bool{"aws": true}, time.Now())
	require.Equal(t, partial.SyncError, ce["aws"].StaleConnectors[0].Note, "a stale connector says what it could not read")
}

// TestCompute_MissingEvidenceNamesItsAssets: a check missing evidence counts
// the live assets that lack it and names them, bounded and sorted, so a person
// can find the bucket behind a not-assessed control.
func TestCompute_MissingEvidenceNamesItsAssets(t *testing.T) {
	samples := []asset.Asset{{ID: "full", Provider: asset.ProviderAWS, Type: "s3_bucket", Metadata: map[string]string{
		"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false",
	}}}
	for i := 12; i >= 1; i-- {
		samples = append(samples, asset.Asset{ID: fmt.Sprintf("b-%02d", i), Provider: asset.ProviderAWS, Type: "s3_bucket",
			Metadata: map[string]string{"public": "false", "bpa_all_enabled": "true"}})
	}
	cov, err := NewService(fakeFindings{}, &fakeInventory{samples: samples}, checks.Default(), freshAWS()).Compute(context.Background())
	require.NoError(t, err)
	got := map[string]UnassessedCheck{}
	for _, u := range statusOf(t, cov, "CIS-AWS-2.1").UnassessedChecks {
		got[u.CheckID] = u
	}
	u := got["aws-s3-public-read"]
	require.Equal(t, GapMissingEvidence, u.Reason)
	require.Equal(t, 12, u.Assets, "every bucket lacking the evidence is counted, not only the named ones")
	require.Len(t, u.AssetIDs, MaxUnassessedAssetIDs, "named up to the bound")
	require.True(t, slices.IsSorted(u.AssetIDs))
	for _, id := range u.AssetIDs {
		require.Regexp(t, `^b-\d\d$`, id, "an asset the check can evaluate is not missing evidence")
	}
}

// TestCompute_AssetsTheLatestSyncDidNotSeeAreNotInventory: a bucket row its
// connector's latest successful sync did not see (last seen further behind
// that sync than SweepAllowance) is a deleted bucket, not a hole in the
// evidence; a row within the allowance, one no connector claims, and one of
// a stale connector stay inventory.
func TestCompute_AssetsTheLatestSyncDidNotSeeAreNotInventory(t *testing.T) {
	full := func(id, conn string, seen time.Time) asset.Asset {
		return asset.Asset{ID: id, Provider: asset.ProviderAWS, Type: "s3_bucket", LastSeen: seen, Metadata: map[string]string{
			"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false", "prov_connector_id": conn,
		}}
	}
	blind := func(id, conn string, seen time.Time) asset.Asset {
		return asset.Asset{ID: id, Provider: asset.ProviderAWS, Type: "s3_bucket", LastSeen: seen,
			Metadata: map[string]string{"public": "false", "bpa_all_enabled": "true", "prov_connector_id": conn}}
	}
	healthy := conn(connector.TypeAWS, &syncedAt)
	healthy.ID = "c-aws"
	state := func(samples []asset.Asset, conns ...connector.Connector) (Status, EvidenceSpec) {
		t.Helper()
		inv := &fakeInventory{samples: samples}
		cov, err := NewService(fakeFindings{}, inv, checks.Default(), &fakeConnectors{conns: conns}).Compute(context.Background())
		require.NoError(t, err)
		return statusOf(t, cov, "CIS-AWS-2.1"), inv.spec
	}

	gone := syncedAt.Add(-SweepAllowance - time.Hour)
	st, spec := state([]asset.Asset{full("live", "c-aws", syncedAt), blind("deleted", "c-aws", gone)}, healthy)
	require.Equal(t, []ConnectorSweep{{ConnectorID: "c-aws", Before: syncedAt.Add(-SweepAllowance)}}, spec.Sweeps)
	require.Equal(t, StatePassing, st.State, "a bucket the latest successful sync did not see is not a gap")

	st, _ = state([]asset.Asset{full("live", "c-aws", syncedAt), blind("lagging", "c-aws", syncedAt.Add(-SweepAllowance+time.Hour))}, healthy)
	require.Equal(t, StatePartial, st.State, "a stamp within the allowance is still inventory")
	require.Equal(t, []string{"lagging"}, st.UnassessedChecks[0].AssetIDs)

	st, _ = state([]asset.Asset{full("live", "c-aws", syncedAt), blind("unattributed", "", gone)}, healthy)
	require.Equal(t, StatePartial, st.State, "a row no connector claims is kept: nothing says it is gone")

	partial := healthy
	partial.PartialStreak = connector.DefaultPartialStreakThreshold
	st, spec = state([]asset.Asset{full("live", "c-aws", syncedAt), blind("deleted", "c-aws", gone)}, partial)
	require.Empty(t, spec.Sweeps, "a stale connector's unread rows are no evidence of deletion")
	require.Equal(t, StateNotAssessed, st.State)
}

// A row in a region its connector's sync leaves out is kept as unread, never
// as evidence. Bug: a complete sync with eu-west-1 excluded kept that
// region's buckets, so the check was evaluated on them alone while the
// region's findings were excluded, and the control read passing. And a
// globally listed bucket there (S3 is listed whatever its region) is read
// every sweep, so one the sweep no longer returns is gone, not unread; one it
// still returns sits in an admin-excluded region, whose findings are left
// out, so it is unread too: a public bucket there must not read passing.
func TestCompute_UnreadRegionRowsGiveNoEvaluatedCredit(t *testing.T) {
	bucket := func(id, scope string, seen time.Time, md map[string]string) asset.Asset {
		m := map[string]string{"prov_connector_id": "c-aws", asset.MetaReadScope: scope}
		for k, v := range md {
			m[k] = v
		}
		return asset.Asset{ID: id, Provider: asset.ProviderAWS, Type: "s3_bucket", Region: "eu-west-1", LastSeen: seen, Metadata: m}
	}
	evidence := map[string]string{"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false"}
	blind := map[string]string{"public": "false", "bpa_all_enabled": "true"}
	excluding := conn(connector.TypeAWS, &syncedAt)
	excluding.ID, excluding.ExcludedRegions = "c-aws", []string{"eu-west-1"}
	gone := syncedAt.Add(-SweepAllowance - time.Hour)
	// The public bucket's finding sits in the excluded region, so the finding
	// reads leave it out.
	findings := fakeFindings{findings: []finding.Finding{{CheckID: "aws-s3-public-bucket", ResourceID: "public"}},
		excludedScope: map[string]bool{"public": true}}
	stateWith := func(c connector.Connector, samples ...asset.Asset) Status {
		t.Helper()
		cov, err := NewService(findings, &fakeInventory{samples: samples}, checks.Default(), &fakeConnectors{conns: []connector.Connector{c}}).Compute(context.Background())
		require.NoError(t, err)
		return statusOf(t, cov, "CIS-AWS-2.1")
	}
	state := func(samples ...asset.Asset) Status { t.Helper(); return stateWith(excluding, samples...) }

	st := state(bucket("unread", asset.ReadScopeRegion, gone, evidence))
	require.Equal(t, StateNotAssessed, st.State, "a check whose only assets sit in an unread region is not evaluated")
	require.Equal(t, GapUnreadRegions, st.UnassessedChecks[0].Reason, "nothing was read, which is not an estate without buckets")
	require.Equal(t, []string{"eu-west-1"}, st.UnassessedChecks[0].Regions)
	require.Equal(t, []string{"unread"}, st.UnassessedChecks[0].AssetIDs)

	read := func(a asset.Asset) asset.Asset { a.Region = "us-east-1"; return a }
	st = state(read(bucket("live", asset.ReadScopeRegion, syncedAt, evidence)), bucket("unread-blind", asset.ReadScopeRegion, gone, blind))
	require.Equal(t, StatePassing, st.State, "the read regions decide it: an unread row is neither credit nor a gap of its own")

	st = state(read(bucket("live-blind", asset.ReadScopeRegion, syncedAt, blind)), bucket("unread-blind", asset.ReadScopeRegion, gone, blind))
	require.Equal(t, StatePartial, st.State)
	require.Equal(t, []string{"live-blind", "unread-blind"}, st.UnassessedChecks[0].AssetIDs, "an unread row may name missing evidence")

	public := map[string]string{"public": "true", "bpa_all_enabled": "false", "public_read": "true", "public_write": "false"}
	st = state(bucket("public", asset.ReadScopeGlobal, syncedAt, public), bucket("deleted", asset.ReadScopeGlobal, gone, blind))
	require.Equal(t, StateNotAssessed, st.State, "a fresh bucket in an admin-excluded region gives no credit: its finding is left out")
	require.Equal(t, GapUnreadRegions, st.UnassessedChecks[0].Reason)
	require.Equal(t, []string{"public"}, st.UnassessedChecks[0].AssetIDs, "a globally listed bucket the sweep no longer returns is gone, not unread")

	// The same bucket in a region that is only unreachable was read by the
	// global scope, and its findings count: it fails the control.
	unreachable := conn(connector.TypeAWS, &syncedAt)
	unreachable.ID, unreachable.UnreachableRegions = "c-aws", []string{"eu-west-1"}
	findings.excludedScope = nil
	st = stateWith(unreachable, bucket("public", asset.ReadScopeGlobal, syncedAt, public))
	require.Equal(t, StateFailing, st.State, "an unreachable region's globally read bucket is evidence, and so is its finding")
}

// A check whose only assets sit in unread regions is evUnread for the
// requirements rollup, never evAbsent, which the rollup reads as neutral: a
// requirement would pass while one of its checks was never assessed. The
// connector is partial, so it has no sweep: an admin-excluded region is
// unread whatever the connector's health.
func TestCheckEvidence_UnreadOnlyIsNeverAbsent(t *testing.T) {
	excluding := conn(connector.TypeAWS, &syncedAt)
	excluding.ID, excluding.ExcludedRegions, excluding.PartialStreak = "c-aws", []string{"eu-west-1"}, 1
	conns := []connector.Connector{excluding}
	bucket := asset.Asset{ID: "b", Provider: asset.ProviderAWS, Type: "s3_bucket", Region: "eu-west-1", LastSeen: syncedAt,
		Metadata: map[string]string{"prov_connector_id": "c-aws", asset.MetaReadScope: asset.ReadScopeGlobal,
			"public": "false", "bpa_all_enabled": "true", "public_read": "false", "public_write": "false"}}
	svc := NewService(fakeFindings{}, &fakeInventory{samples: []asset.Asset{bucket}}, checks.Default(), &fakeConnectors{conns: conns})
	got, err := svc.checkEvidence(context.Background(), conns, []string{"aws-s3-public-bucket"})
	require.NoError(t, err)
	require.Equal(t, evUnread, got["aws-s3-public-bucket"])
	require.Equal(t, []ConnectorRegions{{ConnectorID: "c-aws", Regions: []string{"eu-west-1"}}}, connectorExclusions(conns))

	bucket.Region = "us-east-1"
	svc = NewService(fakeFindings{}, &fakeInventory{samples: []asset.Asset{bucket}}, checks.Default(), &fakeConnectors{conns: conns})
	got, err = svc.checkEvidence(context.Background(), conns, []string{"aws-s3-public-bucket"})
	require.NoError(t, err)
	require.Equal(t, evEvaluated, got["aws-s3-public-bucket"], "a read region's bucket is evidence")
}

// TestConnectorSweeps: only a healthy, enabled connector that has succeeded
// gives a cutoff, SweepAllowance behind its latest success.
func TestConnectorSweeps(t *testing.T) {
	now := time.Now()
	ok := conn(connector.TypeAWS, &syncedAt)
	ok.ID = "ok"
	never := conn(connector.TypeAWS, nil)
	never.ID = "never"
	old := now.Add(-48 * time.Hour)
	stale := conn(connector.TypeAWS, &old)
	stale.ID = "stale"
	partial := ok
	partial.ID, partial.PartialStreak = "partial", connector.DefaultPartialStreakThreshold
	// Two partial syncs that skipped a region still moved last_success_at:
	// a cutoff from them would drop that region's live rows.
	skipping := ok
	skipping.ID, skipping.PartialStreak = "skipping", 2
	// A complete sync that leaves regions out (excluded by an admin, or
	// unreachable) never read them: their rows are kept, not swept.
	gaps := ok
	gaps.ID, gaps.ExcludedRegions, gaps.UnreachableRegions = "gaps", []string{"eu-south-2"}, []string{"me-south-1"}
	disabled := ok
	disabled.ID, disabled.Enabled = "disabled", false
	unnamed := ok
	unnamed.ID = ""
	require.Equal(t, []ConnectorSweep{
		{ConnectorID: "ok", Before: syncedAt.Add(-SweepAllowance)},
		{ConnectorID: "gaps", Before: syncedAt.Add(-SweepAllowance), Unread: []string{"eu-south-2", "me-south-1"}},
	}, connectorSweeps([]connector.Connector{ok, never, stale, partial, skipping, gaps, disabled, unnamed}, now))
	require.Equal(t, 30*time.Hour, SweepAllowance)
}
