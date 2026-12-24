package findingctx

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// TestToResponse_ExposureNeverContradictsMustFixReason reproduces the live API
// bug (GET /api/findings/{id}): exposure.internet_facing:false shipped alongside
// a must_fix_reason asserting transitive internet reachability, with nothing in
// the payload reconciling the two — a responder could not tell whether the
// resource was internet-facing or not. The wire response must always carry a
// field that agrees with must_fix_reason's transitive verdict whenever
// internet_facing is false, so the payload is self-consistent.
func TestToResponse_ExposureNeverContradictsMustFixReason(t *testing.T) {
	f := finding.Finding{
		ID: "f1", Title: "Privilege escalation path", MustFixClass: "must_fix",
		MustFixReason: "reachable from an internet-exposed asset (2 hops)",
	}
	pack := respond.ContextPack{
		Finding:  f,
		Exposure: respond.ExposureFlags{InternetFacing: false, PrivescPeer: true},
		Blast:    respond.BlastSummary{Count: 2},
	}
	fc := FindingContext{ContextPack: pack, Narrative: buildNarrative(pack)}
	out := ToResponse(fc)

	if out.Exposure.InternetFacing {
		t.Fatalf("expected internet_facing:false per the direct edge, got true")
	}
	if out.MustFixReason == "" {
		t.Fatalf("expected must_fix_reason to be carried through")
	}
	// The self-refuting combination from the live bug: internet_facing:false
	// AND must_fix_reason asserting reachability, with the exposure block giving
	// no signal that reconciles them.
	if !out.Exposure.InternetReachable {
		t.Errorf("exposure.internet_reachable must be true when must_fix_reason asserts transitive reachability evidence "+
			"(got internet_facing:false, internet_reachable:false, must_fix_reason=%q — self-refuting payload)", out.MustFixReason)
	}
	// And the narrative must not flatly say "not internet-facing" either.
	if want := "is not internet-facing"; strings.Contains(out.Narrative, want) {
		t.Errorf("narrative flatly claims %q while must_fix_reason asserts reachability\ngot: %s", want, out.Narrative)
	}
}

// TestToResponse_NotInternetFacingAndNotReachable is the control: no
// must-fix reachability evidence, so internet_reachable must stay false.
func TestToResponse_NotInternetFacingAndNotReachable(t *testing.T) {
	f := finding.Finding{ID: "f2", Title: "Misconfigured bucket policy"}
	pack := respond.ContextPack{
		Finding:  f,
		Exposure: respond.ExposureFlags{InternetFacing: false, PrivescPeer: false},
	}
	fc := FindingContext{ContextPack: pack, Narrative: buildNarrative(pack)}
	out := ToResponse(fc)

	if out.Exposure.InternetFacing || out.Exposure.InternetReachable {
		t.Errorf("expected both exposure flags false with no reachability evidence, got %+v", out.Exposure)
	}
}

func TestExposureJSONKeepsIncompleteEvidenceAndModeledReach(t *testing.T) {
	f := finding.Finding{MustFixClass: "elevated", MustFixReason: "modeled internet path (weighted distance 1)"}
	pack := respond.ContextPack{Finding: f}
	data, err := json.Marshal(ToResponse(FindingContext{ContextPack: pack}).Exposure)
	require.NoError(t, err)
	require.JSONEq(t, `{"peers_known":false,"internet_facing":false,"privesc_peer_finding":false,"public_repository":false,"internet_reachable":true,"edge_known":false}`, string(data))
}

// A public repository discloses source; it is not public access to a running
// resource, so its findings never read as internet-facing.
func TestPublicRepositoryIsNotInternetFacing(t *testing.T) {
	repoID := "org/zmij"
	iac := finding.Finding{ID: "iac-1", Source: "iac", ResourceType: "github_repo", ResourceID: repoID, Title: "privileged container"}
	pack := respond.ContextPack{Finding: iac}
	pack.Exposure.PublicRepository, pack.Exposure.PeersKnown, pack.Exposure.EdgeKnown = true, true, true
	out := ToResponse(FindingContext{ContextPack: pack, Narrative: buildNarrative(pack)})
	require.False(t, out.Exposure.InternetFacing)
	require.False(t, out.Exposure.InternetReachable)
	require.True(t, out.Exposure.PublicRepository)
	require.NotContains(t, out.Narrative, "evidence of public access")
	require.Contains(t, out.Narrative, "source is disclosed")
}

func TestRepositoryDeploymentEvidenceInResponse(t *testing.T) {
	pack := respond.ContextPack{
		Finding:     finding.Finding{Source: "supply_chain"},
		SupplyChain: &respond.SupplyChainPath{RepoIDs: []string{"org/repo"}, RepoRead: respond.LineageTruncated, WorkloadRead: respond.LineageUnavailable},
	}
	out := ToResponse(FindingContext{ContextPack: pack, Narrative: buildNarrative(pack)})
	require.Contains(t, out.Narrative, "repository lookup was truncated")
	require.Contains(t, out.Narrative, "Workload deployment evidence is unavailable")
	require.NotContains(t, out.Narrative, "No workload")
	encoded, err := json.Marshal(out.RepositoryLineage)
	require.NoError(t, err)
	require.JSONEq(t, `{"repo_read":"truncated","workload_read":"unavailable","repositories_observed":1,"workloads_observed":0,"deploy_state":"unknown","workloads_running":0,"exposure_known":false}`, string(encoded),
		"the coverage read was skipped, so the count of repositories without an SBOM is unknown and omitted, never 0")
	require.Nil(t, ToResponse(FindingContext{}).RepositoryLineage)
}

func TestRepositoryLineageResponseReportsWithoutSBOMOnlyWhenKnown(t *testing.T) {
	lineage := func(sc respond.SupplyChainPath) string {
		pack := respond.ContextPack{Finding: finding.Finding{Source: "supply_chain"}, SupplyChain: &sc}
		encoded, err := json.Marshal(ToResponse(FindingContext{ContextPack: pack}).RepositoryLineage)
		require.NoError(t, err)
		return string(encoded)
	}
	require.JSONEq(t, `{"repo_read":"unknown","workload_read":"complete","repositories_observed":0,"workloads_observed":0,"deploy_state":"unknown","workloads_running":0,"exposure_known":false}`,
		lineage(respond.SupplyChainPath{RepoRead: respond.LineageUnknown, WorkloadRead: respond.LineageComplete}),
		"a failed coverage read leaves the count unknown")
	require.JSONEq(t, `{"repo_read":"complete","workload_read":"complete","repositories_observed":0,"workloads_observed":0,"deploy_state":"unknown","repositories_without_sbom":0,"repositories_sbom_read":4,"repositories_sbom_unread":0,"workloads_running":0,"exposure_known":false}`,
		lineage(respond.SupplyChainPath{RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete, SBOMKnown: true, SBOM: asset.RepoSBOMCoverage{Read: 4}}))
	require.JSONEq(t, `{"repo_read":"complete","workload_read":"complete","repositories_observed":0,"workloads_observed":0,"deploy_state":"unknown","repositories_without_sbom":3,"repositories_sbom_read":4,"repositories_sbom_unread":0,"workloads_running":0,"exposure_known":false}`,
		lineage(respond.SupplyChainPath{RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete, SBOMKnown: true, SBOM: asset.RepoSBOMCoverage{Read: 4, NotEnabled: 3}}))
}

func TestToResponse_NotesKeepTheirWireShape(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fc := FindingContext{
		NotesKnown: true,
		Notes: []note.View{{
			ID: "n1", Body: "owner is platform", Author: "a@b.example", AuthorKind: "human",
			Status: "confirmed", CreatedAt: at, ExpiresAt: at.Add(time.Hour),
		}},
	}
	data, err := json.Marshal(ToResponse(fc))
	require.NoError(t, err)
	var got struct {
		NotesKnown bool            `json:"notes_known"`
		Notes      json.RawMessage `json:"notes"`
	}
	require.NoError(t, json.Unmarshal(data, &got))
	require.True(t, got.NotesKnown)
	require.JSONEq(t, `[{"id":"n1","body":"owner is platform","author":"a@b.example","author_kind":"human",`+
		`"status":"confirmed","created_at":"2026-01-02T03:04:05Z","expires_at":"2026-01-02T04:04:05Z"}]`, string(got.Notes))

	data, err = json.Marshal(ToResponse(FindingContext{NotesKnown: true}))
	require.NoError(t, err)
	require.NotContains(t, string(data), `"notes":`, "an empty list stays absent")
}

func TestRepositoryLineageResponseCarriesTheRepositoriesWithoutAnSBOM(t *testing.T) {
	pack := respond.ContextPack{
		Finding: finding.Finding{Source: "supply_chain"},
		SupplyChain: &respond.SupplyChainPath{
			RepoRead: respond.LineageComplete, WorkloadRead: respond.LineageComplete,
			SBOM: asset.RepoSBOMCoverage{Read: 8, NotEnabled: 3}, SBOMKnown: true,
		},
	}
	out := ToResponse(FindingContext{ContextPack: pack, Narrative: buildNarrative(pack)})
	require.NotNil(t, out.RepositoryLineage.WithoutSBOM)
	require.Equal(t, 3, *out.RepositoryLineage.WithoutSBOM)
	require.Contains(t, out.Narrative, "3 repositories have no dependency graph and are not covered")
}
