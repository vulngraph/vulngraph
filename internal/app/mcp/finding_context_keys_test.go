package mcp

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

// sentinels fills every exported field reachable from a value with a value
// no other field of its kind holds, so a field copied from the wrong source
// carries the wrong value. Map keys are always "x", which keeps leaf paths
// stable; booleans can only be true.
type sentinels struct{ n int }

func (s *sentinels) next() int { s.n++; return s.n }

func (s *sentinels) fill(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		s.fill(v.Elem())
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			v.Set(reflect.ValueOf(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(s.next()) * time.Minute)))
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				s.fill(v.Field(i))
			}
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			v.SetBytes([]byte(fmt.Sprintf(`{"k":"v%d"}`, s.next())))
			return
		}
		sl := reflect.MakeSlice(v.Type(), 1, 1)
		s.fill(sl.Index(0))
		v.Set(sl)
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		k, e := reflect.New(v.Type().Key()).Elem(), reflect.New(v.Type().Elem()).Elem()
		if k.Kind() == reflect.String {
			k.SetString("x")
		} else {
			s.fill(k)
		}
		s.fill(e)
		m.SetMapIndex(k, e)
		v.Set(m)
	case reflect.String:
		v.SetString(fmt.Sprintf("v%d", s.next()))
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(int64(s.next()))
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(uint64(s.next() % 250))
	case reflect.Float32, reflect.Float64:
		v.SetFloat(float64(s.next()) + 0.5)
	}
}

// leafValues records the leaves of a decoded JSON value by path; arrays read
// as [] and a map-valued field's keys are part of the path.
func leafValues(v any, path string, out map[string]any) {
	switch v := v.(type) {
	case map[string]any:
		for k, c := range v {
			leafValues(c, path+"."+k, out)
		}
	case []any:
		for _, c := range v {
			leafValues(c, path+"[]", out)
		}
	default:
		out[path] = v
	}
}

func jsonLeafValues(t *testing.T, v any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var decoded any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	out := map[string]any{}
	leafValues(decoded, "$", out)
	return out
}

// oldFindingContextKeys maps every leaf of the domain FindingContext, which
// get_finding_context used to serve verbatim, to the leaf of the snake_case
// result that now carries it. A domain field with no entry fails the test, so
// evidence is never dropped from the tool without a decision here.
var oldFindingContextKeys = map[string]string{
	"$.Blast.ByType.x":                         "$.blast.by_type.x",
	"$.Blast.CanAssume[]":                      "$.blast.can_assume[]",
	"$.Blast.CanAssumeRoles":                   "$.blast.can_assume_roles",
	"$.Blast.CanAssumeTruncated":               "$.blast.can_assume_truncated",
	"$.Blast.Count":                            "$.blast.count",
	"$.Blast.GraphAssetsTotal":                 "$.blast.graph_assets_total",
	"$.Blast.GraphAssetsTruncated":             "$.blast.graph_assets_truncated",
	"$.Blast.GraphAssets[].ID":                 "$.blast.graph_assets[].id",
	"$.Blast.GraphAssets[].Name":               "$.blast.graph_assets[].name",
	"$.Blast.GraphAssets[].Score":              "$.blast.graph_assets[].max_score",
	"$.Blast.GraphAssets[].ScoreUnknown":       "$.blast.graph_assets[].risk_unknown",
	"$.Blast.GraphAssets[].Type":               "$.blast.graph_assets[].type",
	"$.Blast.GraphEdgeCounts.x":                "$.blast.graph_edge_counts.x",
	"$.Blast.GraphEdgesTotal":                  "$.blast.graph_edges_total",
	"$.Blast.GraphEdgesTruncated":              "$.blast.graph_edges_truncated",
	"$.Blast.GraphEdges[].DstID":               "$.blast.graph_edges[].dst_id",
	"$.Blast.GraphEdges[].EdgeType":            "$.blast.graph_edges[].edge_type",
	"$.Blast.GraphEdges[].SrcID":               "$.blast.graph_edges[].src_id",
	"$.Blast.Known":                            "$.blast.known",
	"$.Blast.TopReachable[].ID":                "$.blast.top_reachable[].id",
	"$.Blast.TopReachable[].Name":              "$.blast.top_reachable[].name",
	"$.Blast.TopReachable[].Score":             "$.blast.top_reachable[].max_score",
	"$.Blast.TopReachable[].ScoreUnknown":      "$.blast.top_reachable[].risk_unknown",
	"$.Blast.TopReachable[].Type":              "$.blast.top_reachable[].type",
	"$.Blast.Truncated":                        "$.blast.truncated",
	"$.Blast.UnmeasuredReason":                 "$.blast.unmeasured_reason",
	"$.Blast.LowerBound":                       "$.blast.lower_bound_reason",
	"$.Blast.RiskKnown":                        "$.blast.risk_known",
	"$.CVE.Advisory":                           "$.cve.advisory",
	"$.CVE.CVEID":                              "$.cve.cve_id",
	"$.CVE.EPSS":                               "$.cve.epss",
	"$.CVE.EPSSBand":                           "$.cve.epss_band",
	"$.CVE.EPSSKnown":                          "$.cve.epss_known",
	"$.CVE.FixedPackage":                       "$.cve.fixed_package",
	"$.CVE.FixedVersion":                       "$.cve.fixed_version",
	"$.CVE.KEV":                                "$.cve.kev",
	"$.CodeLinksKnown":                         "$.code_links_known",
	"$.SupersessionKnown":                      "$.supersession_known",
	"$.Supersession.SupersededBy[]":            "$.superseded_by[]",
	"$.Supersession.Supersedes[]":              "$.supersedes[]",
	"$.CodeLinks[].File":                       "$.code_links[].file",
	"$.CodeLinks[].FindingID":                  "$.code_links[].finding_id",
	"$.CodeLinks[].Line":                       "$.code_links[].line",
	"$.CodeLinks[].Repo":                       "$.code_links[].repo",
	"$.CodeLinks[].Resolved":                   "$.code_links[].resolved",
	"$.CodeLinks[].Resource":                   "$.code_links[].resource",
	"$.CodeLinks[].Source":                     "$.code_links[].source",
	"$.Exposure.EdgeKnown":                     "$.exposure.edge_known",
	"$.Exposure.EdgeTier":                      "$.exposure.edge_tier",
	"$.Exposure.InternetFacing":                "$.exposure.internet_facing",
	"$.Exposure.PeersKnown":                    "$.exposure.peers_known",
	"$.Exposure.PrivescPeer":                   "$.exposure.privesc_peer_finding",
	"$.Exposure.PublicRepository":              "$.exposure.public_repository",
	"$.PrivilegeTier":                          "$.exposure.privilege_tier",
	"$.FactorsAsOf":                            "$.factors_as_of",
	"$.FactorsKnown":                           "$.factors_known",
	"$.Factors[].ceiling":                      "$.factors[].ceiling",
	"$.Factors[].detail":                       "$.factors[].detail",
	"$.Factors[].floor":                        "$.factors[].floor",
	"$.Factors[].points":                       "$.factors[].points",
	"$.Factors[].root_cause":                   "$.factors[].root_cause",
	"$.Factors[].source":                       "$.factors[].source",
	"$.Factors[].suppress":                     "$.factors[].suppress",
	"$.Finding.CheckID":                        "$.check_id",
	"$.Finding.Dependents":                     "$.impact.dependents", // the live dependents read supersedes enrich's stamp
	"$.Finding.DependentsRead":                 "$.impact.dependents_known",
	"$.Finding.Description":                    "$.description",
	"$.Finding.DetectedAt":                     "$.detected_at",
	"$.Finding.EnrichedAt":                     "$.enriched_at",
	"$.Finding.Environment":                    "$.environment",
	"$.Finding.FirstDetectedAt":                "$.first_detected_at",
	"$.Finding.FixTarget":                      "$.fix_target",
	"$.Finding.ID":                             "$.id",
	"$.Finding.KnownExploited":                 "$.known_exploited",
	"$.Finding.LastRecordedAt":                 "$.last_recorded_at",
	"$.Finding.Metadata.x":                     "$.metadata.x",
	"$.Finding.MustFixClass":                   "$.must_fix_class",
	"$.Finding.MustFixReason":                  "$.must_fix_reason",
	"$.Finding.OwnerConfidence":                "$.owner_confidence",
	"$.Finding.OwnerSource":                    "$.owner_source",
	"$.Finding.OwnerTeam":                      "$.owner_team",
	"$.Finding.Region":                         "$.region",
	"$.Finding.Remediation":                    "$.remediation",
	"$.Finding.ResolutionReason":               "$.resolution_reason",
	"$.Finding.ResolvedAt":                     "$.resolved_at",
	"$.Finding.ResourceID":                     "$.resource_id",
	"$.Finding.ResourceName":                   "$.resource_name",
	"$.Finding.ResourceType":                   "$.resource_type",
	"$.Finding.SafetyClass":                    "$.safety_class",
	"$.Finding.Score":                          "$.score",
	"$.Finding.ScoreBand":                      "$.score_band",
	"$.Finding.Severity":                       "$.severity",
	"$.Finding.Source":                         "$.source",
	"$.Finding.Title":                          "$.title",
	"$.Finding.Type":                           "$.type",
	"$.Finding.Unused":                         "$.impact.unused", // the live liveness read supersedes enrich's stamp
	"$.Identity.AttachedRoleIDs[]":             "$.identity.attached_role_ids[]",
	"$.Identity.ExecutesAsID":                  "$.identity.executes_as",
	"$.Identity.FederatedRepoIDs[]":            "$.identity.federated_repo_ids[]",
	"$.Impact.Dependents":                      "$.impact.dependents",
	"$.Impact.DependentsKnown":                 "$.impact.dependents_known",
	"$.Impact.DependentsLowerBound":            "$.impact.dependents_lower_bound",
	"$.Impact.DependentsUnknownReason":         "$.impact.dependents_unknown_reason",
	"$.OwnerLink.Repo":                         "$.where.owner.text",
	"$.OwnerLink.Confidence":                   "$.where.owner.text",
	"$.OwnerLink.Provenance":                   "$.where.owner.text",
	"$.Impact.FixLocation.Account":             "$.impact.fix_location.account",
	"$.Impact.FixLocation.Confidence":          "$.impact.fix_location.confidence",
	"$.Impact.FixLocation.Hint":                "$.impact.fix_location.hint",
	"$.Impact.FixLocation.Kind":                "$.impact.fix_location.kind",
	"$.Impact.FixLocation.Region":              "$.impact.fix_location.region",
	"$.Impact.FixLocation.Repo":                "$.impact.fix_location.repo",
	"$.Impact.Signals[]":                       "$.impact.signals[]",
	"$.Impact.Unused":                          "$.impact.unused",
	"$.Narrative":                              "$.narrative",
	"$.NotesKnown":                             "$.notes_known",
	"$.ScoreLogicKnown":                        "$.score_logic_known",
	"$.ScoreLogic.Version":                     "$.score_logic_version",
	"$.ScoreLogic.Stale":                       "$.score_logic_stale",
	"$.ScoreLogic.Scored":                      "$.score_logic_known",
	"$.Notes[].author":                         "$.notes[].author",
	"$.Notes[].author_kind":                    "$.notes[].author_kind",
	"$.Notes[].body":                           "$.notes[].body",
	"$.Notes[].created_at":                     "$.notes[].created_at",
	"$.Notes[].expires_at":                     "$.notes[].expires_at",
	"$.Notes[].id":                             "$.notes[].id",
	"$.Notes[].status":                         "$.notes[].status",
	"$.Peers[].CheckID":                        "$.peers[].check_id",
	"$.Peers[].Score":                          "$.peers[].score",
	"$.Peers[].ScoreKnown":                     "$.peers[].score_known",
	"$.Peers[].ScoreBand":                      "$.peers[].score_band",
	"$.Peers[].Severity":                       "$.peers[].severity",
	"$.Peers[].Title":                          "$.peers[].title",
	"$.Peers[].Type":                           "$.peers[].type",
	"$.Provenance.AccountID":                   "$.provenance.account_id",
	"$.Provenance.AgeBucket":                   "$.provenance.age_bucket",
	"$.Provenance.Connector":                   "$.provenance.connector",
	"$.Provenance.Env.Env":                     "$.provenance.classified_environment",
	"$.Provenance.Env.Source":                  "$.provenance.classified_environment_source",
	"$.Provenance.Environment":                 "$.provenance.environment",
	"$.Provenance.Owner":                       "$.provenance.owner",
	"$.Provenance.Region":                      "$.provenance.region",
	"$.Provenance.Routed.Confidence":           "$.owner_confidence",
	"$.Provenance.Routed.Source":               "$.owner_source",
	"$.Provenance.Routed.Team":                 "$.owner_team",
	"$.Provenance.RoutedEnvironment":           "$.environment",
	"$.Provenance.SourceCandidates":            "$.provenance.source_candidates",
	"$.Provenance.SourceCandidatesKnown":       "$.provenance.source_candidates_known",
	"$.Provenance.SourceConfidence":            "$.provenance.source_confidence",
	"$.Provenance.SourceReason":                "$.provenance.source_reason",
	"$.Provenance.SourceRepo":                  "$.provenance.source_repo",
	"$.Reasoning.ActionClass":                  "$.reasoning.action_class",
	"$.Reasoning.BlastRadius":                  "$.reasoning.blast_radius",
	"$.Reasoning.BlastRadiusKnown":             "$.reasoning.blast_radius_known",
	"$.Reasoning.BlastRadiusUnmeasuredReason":  "$.reasoning.blast_radius_unmeasured_reason",
	"$.Reasoning.BlastRadiusLowerBoundReason":  "$.reasoning.blast_radius_lower_bound_reason",
	"$.Reasoning.CoVeConcerns[]":               "$.reasoning.cove_concerns[]",
	"$.Reasoning.ConfidenceBand":               "$.reasoning.confidence_band",
	"$.Reasoning.ConfidenceScore":              "$.reasoning.confidence_score",
	"$.Reasoning.DecidedAt":                    "$.reasoning.decided_at",
	"$.Reasoning.EffectiveN":                   "$.reasoning.effective_n",
	"$.Reasoning.Outcome":                      "$.reasoning.outcome",
	"$.Reasoning.Rationale":                    "$.reasoning.rationale",
	"$.Reasoning.SafetyBand":                   "$.reasoning.safety_band",
	"$.Reasoning.SampleCount":                  "$.reasoning.sample_count",
	"$.Reasoning.Summary":                      "$.reasoning.summary",
	"$.Reasoning.Stale":                        "$.reasoning.stale",
	"$.Reasoning.LogicVersion":                 "$.reasoning.logic_version",
	"$.Reasoning.CurrentLogicVersion":          "$.reasoning.current_logic_version",
	"$.Reasoning.StaleReason":                  "$.reasoning.stale_reason",
	"$.Reasoning.StaleSummary":                 "$.reasoning.stale_summary",
	"$.Reasoning.StaleRationale":               "$.reasoning.stale_rationale",
	"$.Reasoning.Requeued":                     "$.reasoning.requeued",
	"$.Reasoning.NotRequeuedReason":            "$.reasoning.not_requeued_reason",
	"$.ReasoningKnown":                         "$.reasoning_known",
	"$.ReasoningStatus":                        "$.reasoning_status",
	"$.SupplyChain.DeployState":                "$.repository_lineage.deploy_state",
	"$.SupplyChain.ExposureKnown":              "$.repository_lineage.exposure_known",
	"$.SupplyChain.ExposureTier":               "$.repository_lineage.exposure_tier",
	"$.SupplyChain.InventoryGap":               "$.repository_lineage.inventory_gap",
	"$.SupplyChain.RepoIDs[]":                  "$.supply_chain.repo_ids[]",
	"$.SupplyChain.RepoRead":                   "$.supply_chain.repo_read",
	"$.SupplyChain.Running":                    "$.supply_chain.running",
	"$.SupplyChain.SBOM.NotEnabled":            "$.repository_lineage.repositories_without_sbom",
	"$.SupplyChain.SBOM.Read":                  "$.repository_lineage.repositories_sbom_read",
	"$.SupplyChain.SBOM.Unread":                "$.repository_lineage.repositories_sbom_unread",
	"$.SupplyChain.SBOMKnown":                  "$.repository_lineage.repositories_sbom_read", // the counts are present exactly when it is true
	"$.SupplyChain.WorkloadRead":               "$.supply_chain.workload_read",
	"$.SupplyChain.Workloads[].ID":             "$.supply_chain.workloads[].id",
	"$.SupplyChain.Workloads[].Type":           "$.supply_chain.workloads[].type",
	"$.Suppression.Expired":                    "$.exception_expired",
	"$.Suppression.Suppressed":                 "$.is_suppressed",
	"$.Suppression.Suppression.ExpiresAt":      "$.suppression_expires_at",
	"$.Suppression.Suppression.FindingID":      "$.id", // the suppression's finding is this one
	"$.Suppression.Suppression.LastReviewedAt": "$.suppression_last_reviewed_at",
	"$.Suppression.Suppression.Reason":         "$.suppression_reason",
	"$.Suppression.Suppression.ReviewedBy":     "$.suppression_reviewed_by",
	"$.Suppression.Suppression.SuppressedAt":   "$.suppressed_at",
	"$.Suppression.Suppression.SuppressedBy":   "$.suppressed_by",
	"$.SuppressionKnown":                       "$.suppression_known",
	"$.Where.Kind":                             "$.where.kind",
	"$.Where.What.State":                       "$.where.what.state",
	"$.Where.What.Text":                        "$.where.what.text",
	"$.Where.What.Links[].ID":                  "$.where.what.links[].id",
	"$.Where.What.Links[].Kind":                "$.where.what.links[].kind",
	"$.Where.What.Links[].Label":               "$.where.what.links[].label",
	"$.Where.Location.State":                   "$.where.location.state",
	"$.Where.Location.Text":                    "$.where.location.text",
	"$.Where.Location.Links[].ID":              "$.where.location.links[].id",
	"$.Where.Location.Links[].Kind":            "$.where.location.links[].kind",
	"$.Where.Location.Links[].Label":           "$.where.location.links[].label",
	"$.Where.Running.State":                    "$.where.running.state",
	"$.Where.Running.Text":                     "$.where.running.text",
	"$.Where.Running.Links[].ID":               "$.where.running.links[].id",
	"$.Where.Running.Links[].Kind":             "$.where.running.links[].kind",
	"$.Where.Running.Links[].Label":            "$.where.running.links[].label",
	"$.Where.Exposure.State":                   "$.where.exposure.state",
	"$.Where.Exposure.Text":                    "$.where.exposure.text",
	"$.Where.Exposure.Links[].ID":              "$.where.exposure.links[].id",
	"$.Where.Exposure.Links[].Kind":            "$.where.exposure.links[].kind",
	"$.Where.Exposure.Links[].Label":           "$.where.exposure.links[].label",
	"$.Where.Blast.State":                      "$.where.blast.state",
	"$.Where.Blast.Text":                       "$.where.blast.text",
	"$.Where.Blast.Links[].ID":                 "$.where.blast.links[].id",
	"$.Where.Blast.Links[].Kind":               "$.where.blast.links[].kind",
	"$.Where.Blast.Links[].Label":              "$.where.blast.links[].label",
	"$.Where.Origin.State":                     "$.where.origin.state",
	"$.Where.Origin.Text":                      "$.where.origin.text",
	"$.Where.Origin.Links[].ID":                "$.where.origin.links[].id",
	"$.Where.Origin.Links[].Kind":              "$.where.origin.links[].kind",
	"$.Where.Origin.Links[].Label":             "$.where.origin.links[].label",
	"$.Where.Owner.State":                      "$.where.owner.state",
	"$.Where.Owner.Text":                       "$.where.owner.text",
	"$.Where.Owner.Links[].ID":                 "$.where.owner.links[].id",
	"$.Where.Owner.Links[].Kind":               "$.where.owner.links[].kind",
	"$.Where.Owner.Links[].Label":              "$.where.owner.links[].label",
	"$.Where.Environment.State":                "$.where.environment.state",
	"$.Where.Environment.Text":                 "$.where.environment.text",
	"$.Where.Environment.Links[].ID":           "$.where.environment.links[].id",
	"$.Where.Environment.Links[].Kind":         "$.where.environment.links[].kind",
	"$.Where.Environment.Links[].Label":        "$.where.environment.links[].label",
	"$.Where.Fix.State":                        "$.where.fix.state",
	"$.Where.Fix.Text":                         "$.where.fix.text",
	"$.Where.Fix.Links[].ID":                   "$.where.fix.links[].id",
	"$.Where.Fix.Links[].Kind":                 "$.where.fix.links[].kind",
	"$.Where.Fix.Links[].Label":                "$.where.fix.links[].label",
}

// derivedFromOtherSources are the old leaves whose new leaf is computed, or
// read from a fresher source, rather than copied, so their values differ by
// design: only the presence of the new leaf is checked.
var derivedFromOtherSources = map[string]string{
	"$.Finding.Dependents":                "the live dependents read supersedes enrich's stamp",
	"$.Finding.DependentsRead":            "the live dependents read's verdict supersedes enrich's stamp",
	"$.Finding.Unused":                    "the live liveness read supersedes enrich's stamp",
	"$.Provenance.Routed.Confidence":      "the finding's own routed owner, copied into the decide context",
	"$.Provenance.Routed.Source":          "the finding's own routed owner, copied into the decide context",
	"$.Provenance.Routed.Team":            "the finding's own routed owner, copied into the decide context",
	"$.Provenance.RoutedEnvironment":      "the finding's own routed environment, copied into the decide context",
	"$.SupplyChain.SBOMKnown":             "the SBOM counts are present exactly when it is true",
	"$.Suppression.Suppression.FindingID": "the suppression's finding is this one",
	"$.OwnerLink.Repo":                    "an input to the owner line, which names the repository the claim came from",
	"$.OwnerLink.Confidence":              "an input to the owner line, which states the claim's confidence",
	"$.OwnerLink.Provenance":              "an input to the owner line, which says how the claim was derived",
	"$.ScoreLogic.Scored":                 "a never-scored finding reads as no version and not stale",
}

// get_finding_context dropped nothing when it moved off the domain struct:
// every leaf the old verbatim FindingContext carried, for a context whose
// every field holds its own sentinel, has a leaf in the new result holding
// the same value.
func TestGetFindingContext_KeepsEveryOldField(t *testing.T) {
	var fc findingctx.FindingContext
	(&sentinels{}).fill(reflect.ValueOf(&fc).Elem())
	// The finding page lists only edges between its listed assets.
	fc.Blast.GraphAssets = append(fc.Blast.GraphAssets, respond.AssetRef{ID: "v-dst", Name: "v-dst-name", Type: "v-dst-type", Score: 1, ScoreUnknown: true})
	fc.Blast.GraphEdges[0].SrcID, fc.Blast.GraphEdges[0].DstID = fc.Blast.GraphAssets[0].ID, "v-dst"
	old := jsonLeafValues(t, fc)

	h := NewHandler(fakeAssets{}, fakeFindings{}, fixedFindingCtx{fc}, fakeCompliance{}, fakeGraph{}, nil, nil, &fakeSuppress{}, nil, nil, nil)
	got := map[string]any{}
	leafValues(fencedBody(t, rpc(t, h, toolCall(t, "get_finding_context", map[string]any{"finding_id": "x"}))), "$", got)

	var unmapped, missing, wrong []string
	for path, want := range old {
		to, ok := oldFindingContextKeys[path]
		v, present := got[to]
		_, derived := derivedFromOtherSources[path]
		switch {
		case !ok:
			unmapped = append(unmapped, path)
		case !present:
			missing = append(missing, path+" -> "+to)
		case !derived && v != want:
			wrong = append(wrong, fmt.Sprintf("%s -> %s: %v, want %v", path, to, v, want))
		}
	}
	for path := range derivedFromOtherSources {
		require.Contains(t, old, path, "derivedFromOtherSources names %s, which the domain context no longer carries", path)
	}
	sort.Strings(unmapped)
	sort.Strings(missing)
	sort.Strings(wrong)
	require.Empty(t, unmapped, "a FindingContext field with no place in get_finding_context: add it to the result and to oldFindingContextKeys")
	require.Empty(t, missing, "a field get_finding_context used to carry is gone")
	require.Empty(t, wrong, "a field is carried from the wrong source")
}
