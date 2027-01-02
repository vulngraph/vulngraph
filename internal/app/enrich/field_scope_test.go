package enrich

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/memory"
)

var updateFieldOutputs = flag.Bool("update-field-outputs", false,
	"record the probed fields' outputs in testdata/field_outputs.json (after a bump)")

const fieldOutputsGolden = "testdata/field_outputs.json"

// scopeFixtures are one finding of every source and type production holds,
// on a fixed estate (newPageEstate), so a logic change shows which of them
// it moves. Add a fixture when a source or type is added.
func scopeFixtures() []finding.Finding {
	f := func(id, source, check, typ string, sev finding.Severity, resource, resourceType string) finding.Finding {
		return finding.Finding{ID: id, Source: source, CheckID: check, Type: typ, Severity: sev, ResourceID: resource, ResourceType: resourceType}
	}
	kev := f("supply-chain-kev", "supply_chain", "CVE-2026-0001", "vulnerable_dependency", finding.SeverityCritical, pagePkg, "package")
	kev.KnownExploited = true
	privesc := f("cspm-privesc", "cspm", "aws-privesc-16", "ciem_privesc", finding.SeverityCritical, "role-a", "iam_role")
	privesc.Metadata = map[string]string{finding.EscalationKey: finding.EscalationUnknown}
	secret := f("ghas-secret", "ghas_secrets", "stripe_secret_key", "exposure", finding.SeverityHigh, "repo-1", "github_repo")
	secret.Metadata = map[string]string{finding.SecretValidityKey: "active"}
	return []finding.Finding{
		f("workflow-rce", "cspm", "github-workflow-expression-injection", "misconfiguration", finding.SeverityHigh, "workflow-example", "github_workflow"),
		f("oidc-wildcard", "cspm", "aws-iam-github-oidc-wildcard-repo", "exposure", finding.SeverityHigh, "role-a", "iam_role"),
		f("supply-chain", "supply_chain", "CVE-2026-0002", "vulnerable_dependency", finding.SeverityHigh, pagePkg, "package"),
		f("supply-chain-image", "supply_chain", "CVE-2099-0001", "vulnerable_dependency", finding.SeverityHigh, "img-1", "container_image"),
		kev,
		f("supply-chain-coverage", "supply_chain", "sbom-coverage", "coverage", finding.SeverityLow, "repo-1", "github_repo"),
		f("vm-vuln", "vm_vuln", "CVE-2026-0003", "vulnerable_package", finding.SeverityMedium, "i-1", "ec2_instance"),
		f("cspm-misconfig", "cspm", "aws-ec2-imdsv1", "misconfiguration", finding.SeverityMedium, "i-1", "ec2_instance"),
		f("cspm-hygiene", "cspm", "aws-iam-rotate-keys", "hygiene", finding.SeverityLow, "role-a", "iam_role"),
		privesc,
		f("cspm-exposure", "cspm", "aws-s3-public", "exposure", finding.SeverityHigh, "b-1", "s3_bucket"),
		f("cspm-pod", "cspm", "k8s-privileged", "misconfiguration", finding.SeverityHigh, "pod-1", "k8s_pod"),
		f("cspm-image", "cspm", "image-root-user", "misconfiguration", finding.SeverityMedium, "img-1", "container_image"),
		f("iac", "iac", "tf-s3-public", "misconfiguration", finding.SeverityHigh, "b-2", "s3_bucket"),
		f("code", "ghas_code_scanning", "go/sql-injection", "code_vulnerability", finding.SeverityHigh, "repo-1", "github_repo"),
		secret,
		f("guardduty", "aws_guardduty", "Backdoor:EC2/C&CActivity.B", "threat", finding.SeverityHigh, "i-1", "ec2_instance"),
		f("guardduty-dns", "aws_guardduty", "Trojan:EC2/DNSDataExfiltration!DNS", "threat", finding.SeverityHigh, "i-1", "ec2_instance"),
		f("scc", "gcp_scc", "Persistence: IAM Anomalous Grant", "threat", finding.SeverityHigh, "role-a", "iam_role"),
		f("defender", "azure_defender", "Suspicious process executed", "threat", finding.SeverityCritical, "i-1", "ec2_instance"),
		f("nuclei", "nuclei", "CVE-2021-44228", "web_vulnerability", finding.SeverityCritical, "b-1", "s3_bucket"),
		f("guardduty-coverage", "aws_guardduty", "guardduty-coverage", "coverage", finding.SeverityMedium, "i-1", "ec2_instance"),
		f("no-resource", "cspm", "aws-account-password-policy", "misconfiguration", finding.SeverityLow, "", ""),
		f("base-image", "base_image", "base-ubuntu-22.04", "root_cause", finding.SeverityHigh, "img-1", "container_image"),
		f("base-image-reachable", "base_image", "container-image-os-end-of-life", "misconfiguration", finding.SeverityHigh, "image-modeled", "container_image"),
		f("ci-access", "ci_access", "oidc-unpinned", "unmonitored_federation", finding.SeverityMedium, "role-a", "iam_role"),
		f("not-in-inventory", "cspm", "aws-ec2-imdsv1", "misconfiguration", finding.SeverityMedium, "i-gone", "ec2_instance"),
	}
}

// probeReach and probeBlast answer the must-fix and safety walks the same
// way for every run: the instance two hops from the internet, everything
// else measured unreachable, three assets in every blast radius.
type probeReach struct{}

func (probeReach) InternetHops(_ context.Context, id string) (int, bool, error) {
	if id == "image-modeled" {
		return 1, true, nil
	}
	if id == "i-1" {
		return 2, true, nil
	}
	return reachNone, true, nil
}

type probeBlast struct{}

func (probeBlast) BlastRadiusCount(context.Context, string, int) (int, error) { return 3, nil }

func (probeBlast) BlastRadius(context.Context, string, int) (asset.BlastRadius, error) {
	return asset.BlastRadius{}, nil
}

// probeExposure reads the bucket's exposure confirmed and every other
// resource's unknown.
type probeExposure struct{}

func (probeExposure) ExposureAssess(_ context.Context, a asset.Asset) (string, asset.ExposureUnknown, error) {
	if a.ID == "b-1" {
		return asset.PublicAccessConfirmed, "", nil
	}
	return asset.ExposureTierUnknown, "", nil
}

type probeConfidence struct{}

func (probeConfidence) AssetConfidence(_ context.Context, assetType string) (memory.Confidence, error) {
	if assetType == "iam_role" {
		return memory.Confidence{Score: 0.2, EffectiveN: 12, SampleCount: 12, Band: memory.BandLow}, nil
	}
	return memory.Confidence{}, nil
}

type probeEPSS struct{}

func (probeEPSS) Score(cve string) (float64, bool) {
	return 0.6, strings.HasPrefix(cve, "CVE-2026-000")
}
func (probeEPSS) Loaded() bool { return true }

// probePeers puts a second threat detection and an exposure finding on the
// instance, so the corroboration and combination sources have peers.
type probePeers struct{}

func (probePeers) Peers(_ context.Context, id string) ([]finding.Finding, error) {
	if id != "i-1" {
		return nil, nil
	}
	return []finding.Finding{
		{ID: "peer-threat", Source: "aws_guardduty", CheckID: "CryptoCurrency:EC2/BitcoinTool.B", Type: "threat", Severity: finding.SeverityHigh, ResourceID: id},
		{ID: "peer-exposure", Source: "cspm", CheckID: "aws-sg-open", Type: "exposure", Severity: finding.SeverityHigh, ResourceID: id},
	}, nil
}

type probeCounter struct{}

func (probeCounter) CountByCheckID(context.Context, string, string) (int, error) { return 4, nil }

type probeSweep struct{}

func (probeSweep) BlastCorrelated(context.Context, string) error { return nil }

type probeSSO struct{}

func (probeSSO) ResolveRole(context.Context, asset.Asset) (SSOInfo, bool) { return SSOInfo{}, false }

// probeSupplyChain says the package runs, exposed, on a fully read estate.
type probeSupplyChain struct{}

func (probeSupplyChain) PackageDeployExposure(context.Context, string) (bool, bool, bool, error) {
	return true, true, false, nil
}
func (probeSupplyChain) RepoDeployExposure(context.Context, string) (bool, bool, bool, error) {
	return true, false, false, nil
}
func (probeSupplyChain) FleetCanonical(context.Context, finding.Finding) (bool, int, error) {
	return true, 2, nil
}
func (probeSupplyChain) RepoSBOMFullyRead(context.Context) (bool, error) { return true, nil }
func (probeSupplyChain) PackageRuntimeProven(context.Context, string) (bool, error) {
	return true, nil
}
func (probeSupplyChain) PackageImages(context.Context, string) (int, bool, error) {
	return 1, false, nil
}
func (probeSupplyChain) ImageDeploy(context.Context, string) (bool, bool, bool, bool, asset.DeployState, error) {
	return true, true, false, true, asset.DeployDeployed, nil
}

var probeNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// probeScoreSources are the scoring sources the probe runs, each over the
// fixed estate and fakes; unprobedScoreSources are the ones it does not.
func probeScoreSources(e *pageEstate) []Source {
	return []Source{
		BaseSeverity{}, ExposureType{Exposure: probeExposure{}}, CriticalFloor{}, SignalFloor{}, HygieneCeiling{},
		KEV{}, RootCauseKEV{}, BlastRadius{Provider: probeBlast{}, Counter: probeBlast{}, Sweep: probeSweep{}},
		TeamHistory{Provider: probeConfidence{}}, &CrossCluster{Findings: probeCounter{}}, EPSS{Scores: probeEPSS{}},
		PrincipalClass{}, InternetReach{Reach: probeReach{}, Exposure: probeExposure{}},
		IdentityHygiene{Assets: e, Edges: e, SSO: probeSSO{}}, FindingAge{Now: func() time.Time { return probeNow }},
		ThreatFloor{Findings: probePeers{}}, AttackPaths{Findings: probePeers{}}, ToxicCombo{Findings: probePeers{}, Reach: probeReach{}},
	}
}

// unprobedScoreSources are the production scoring sources the probe does not
// run, with why: a change to them is caught by their own tests, and on stored
// findings only by the freshness backstop (ENRICH_MAX_AGE), never by this
// guard (ADR 116).
var unprobedScoreSources = map[string]string{
	"DNSTakeover":         "resolves DNS; its decision table is guarded in sources_dns_takeover_test.go",
	"TakeoverProbe":       "makes an HTTP probe; guarded in sources_takeover_probe_test.go",
	"SupplyChainExposure": "walks the graph engine's package lineage; guarded in sources_supply_chain*_test.go",
}

// Every scoring source the worker wires (cmd/graph/worker.go) and the peer
// sources (peers.go) is probed or listed in unprobedScoreSources: a source
// added unprobed and unlisted would change scores no guard sees.
func TestProbedScoreSourcesCoverTheWiredOnes(t *testing.T) {
	covered := map[string]bool{}
	for _, src := range probeScoreSources(newPageEstate()) {
		covered[reflect.Indirect(reflect.ValueOf(src)).Type().Name()] = true
	}
	for name := range unprobedScoreSources {
		require.False(t, covered[name], "%s is probed and listed unprobed", name)
		covered[name] = true
	}
	worker, err := os.ReadFile(filepath.Join("..", "..", "..", "cmd", "graph", "worker.go"))
	require.NoError(t, err)
	start := strings.Index(string(worker), "enrich.NewService(findingSvc, signalRepo, []enrich.Source{")
	require.Positive(t, start)
	block := string(worker)[start:]
	block = block[:strings.Index(block, "\n\t},\n")]
	wired := map[string]bool{}
	for _, m := range regexp.MustCompile(`enrich\.([A-Z]\w+)\{`).FindAllStringSubmatch(block, -1) {
		wired[m[1]] = true
	}
	// The two sources wired as variables.
	for variable, typ := range map[string]string{"blastSource,": "BlastRadius", "supplyChainExposure,": "SupplyChainExposure"} {
		require.Contains(t, block, variable)
		wired[typ] = true
	}
	delete(wired, "Source")
	peers, err := os.ReadFile("peers.go")
	require.NoError(t, err)
	for _, m := range regexp.MustCompile(`([A-Z]\w+)\{Findings: evidence`).FindAllStringSubmatch(string(peers), -1) {
		wired[m[1]] = true
	}
	require.Greater(t, len(wired), 15)
	for name := range wired {
		require.True(t, covered[name], "scoring source %s is neither probed nor listed in unprobedScoreSources", name)
	}
}

// fieldProbes compute a field's stored output for a fixture through the
// field's own code, as one string. A field is probed here or listed in
// unprobedFields with why.
func fieldProbes() map[enrichcache.Field]func(context.Context, *pageEstate, finding.Finding) string {
	now := probeNow
	seedOf := func(ctx context.Context, e *pageEstate, f finding.Finding) (seed seedRead) {
		a, err := e.Get(ctx, f.ResourceID)
		return seedRead{asset: a, err: err, fetched: true}
	}
	risk := func(ctx context.Context, e *pageEstate, f finding.Finding) (int, string, string) {
		batch := &batchEstate{pageEstate: e}
		svc := &Service{safety: batch}
		page := withPageMemo(ctx)
		svc.preloadWorkflowRisk(page, []finding.Finding{f})
		return svc.workflowRiskFor(page, f, seedOf(ctx, e, f).asset)
	}
	score := func(ctx context.Context, e *pageEstate, f finding.Finding) Score {
		var factors []Factor
		for _, s := range probeScoreSources(e) {
			if fac, ok, _ := s.Evaluate(ctx, f); ok {
				factors = append(factors, fac)
			}
		}
		if floor, _, why := risk(ctx, e, f); floor > 0 {
			factors = append(factors, workflowFactor(floor, why))
		}
		return Aggregate(factors)
	}
	mustFix := func(ctx context.Context, e *pageEstate, f finding.Finding) (string, string) {
		class, reason := assessMustFix(ctx, f, seedOf(ctx, e, f).asset, probeReach{}, probeBlast{}, probeSupplyChain{}, probeSSO{}, e, now)
		if _, cl, why := risk(ctx, e, f); workflowRiskCheck(f.CheckID) && cl == "" && why != "" {
			class, reason = "", why
		} else if cl != "" && (!f.KnownExploited || cl != MustFixRoutine) {
			class, reason = cl, why
		}
		reason = observedExposureReason(ctx, probeExposure{}, f, class, reason)
		return class, statedReason(class, reason)
	}
	return map[enrichcache.Field]func(context.Context, *pageEstate, finding.Finding) string{
		enrichcache.FieldDependents: func(ctx context.Context, e *pageEstate, f finding.Finding) string {
			if f.ResourceID == "" {
				return "no resource"
			}
			deps, _ := e.EdgesIntoTypes(ctx, f.ResourceID, dependentEdgeTypes)
			m := dependentsOf(seedOf(ctx, e, f).asset, deps)
			return fmt.Sprintf("%d %s", m.Count, finding.DependentsReadOf(m.Known, m.LowerBound))
		},
		enrichcache.FieldSafety: func(ctx context.Context, e *pageEstate, f finding.Finding) string {
			sig := assessSafety(ctx, e, probeReach{}, f, seedOf(ctx, e, f).asset, now)
			return fmt.Sprintf("%q unused=%v fix=%q", sig.Class, sig.Unused, sig.FixTarget)
		},
		enrichcache.FieldMustFix: func(ctx context.Context, e *pageEstate, f finding.Finding) string {
			class, reason := mustFix(ctx, e, f)
			return fmt.Sprintf("%q %q", class, reason)
		},
		enrichcache.FieldScore: func(ctx context.Context, e *pageEstate, f finding.Finding) string {
			s := score(ctx, e, f)
			var parts []string
			for _, fac := range s.Factors {
				parts = append(parts, fmt.Sprintf("%s:%d", fac.Source, fac.Points))
			}
			sort.Strings(parts)
			return fmt.Sprintf("%d %s [%s]", s.Value, s.Band, strings.Join(parts, " "))
		},
		enrichcache.FieldConsistency: func(ctx context.Context, e *pageEstate, f finding.Finding) string {
			class, reason := mustFix(ctx, e, f)
			f.SafetyClass = assessSafety(ctx, e, probeReach{}, f, seedOf(ctx, e, f).asset, now).Class
			r := reconcileConsistency(f, score(ctx, e, f), class, reason)
			return fmt.Sprintf("%d %s %q %q %q %v", r.Score.Value, r.Score.Band, r.MustFixClass, r.MustFixReason, r.SafetyClass, r.Violations)
		},
	}
}

// unprobedFields are the fields the probe does not compute, with why; their
// logic is guarded by their own tests.
var unprobedFields = map[enrichcache.Field]string{
	enrichcache.FieldRouting: "owner resolution reads tags, defined_in edges and CODEOWNERS through asset.ResolveOwnership, guarded by its own table tests",
	enrichcache.FieldBelief:  "the belief is formed by the belief domain from the stored verdict, guarded there",
}

// fieldOutputs are a field's probed outputs and the versions they were
// recorded under: the field's own and every field it reads, since an output
// moves when any of them does (the cascade).
type fieldOutputs struct {
	Versions enrichcache.Versions `json:"versions"`
	Outputs  map[string]string    `json:"outputs"`
	Previous *fieldOutputs        `json:"previous,omitempty"`
}

// upstreamVersions is the current version of f and of every field it reads,
// directly or through another.
func upstreamVersions(f enrichcache.Field) enrichcache.Versions {
	out := enrichcache.Versions{}
	var walk func(enrichcache.Field)
	walk = func(f enrichcache.Field) {
		if _, seen := out[f]; seen {
			return
		}
		l, _ := enrichcache.Logic(f)
		out[f] = l.Current()
		for _, d := range l.DependsOn {
			walk(d)
		}
	}
	walk(f)
	return out
}

// TestFieldOutputsStayInScope is the scope guard of the per-field logic
// versions (ADR 116): a field's output for any fixture may change only with
// a bump of that field's version or of a field it reads, and only for the
// fixtures in the scopes those bumps declare. Without it a logic change
// could reach stored findings no version records (they keep the old output
// forever), or a bump could claim a narrower scope than it moves (the
// findings outside it keep the old output, because the pass never visits
// them).
//
// When it fails after an intended change: append a Bump to the field in
// enrichcache.Fields with the scope the change reaches, then run
//
//	go test ./internal/app/enrich -run TestFieldOutputsStayInScope -update-field-outputs
//
// which records the new outputs only if every moved fixture is in the
// bumps' scopes, and keeps the outputs before them, so this test checks the
// claim on every run.
func TestFieldOutputsStayInScope(t *testing.T) {
	probes := fieldProbes()
	for _, l := range enrichcache.Fields {
		_, probed := probes[l.Field]
		_, exempt := unprobedFields[l.Field]
		require.True(t, probed != exempt, "field %s must be probed or listed in unprobedFields, not both", l.Field)
	}
	golden := map[enrichcache.Field]*fieldOutputs{}
	raw, err := os.ReadFile(fieldOutputsGolden)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &golden))

	fixtures := scopeFixtures()
	keyOf := map[string]enrichcache.Key{}
	for _, f := range fixtures {
		keyOf[f.ID] = enrichcache.Key{Source: f.Source, CheckID: f.CheckID, Type: f.Type}
	}
	for _, l := range enrichcache.Fields {
		probe, ok := probes[l.Field]
		if !ok {
			continue
		}
		estate := newPageEstate()
		estate.rows["workflow-example"] = asset.Asset{ID: "workflow-example", Type: "github_workflow", Metadata: map[string]string{"source_visibility": "public", "source_is_fork": "false"}}
		estate.from["workflow-example"] = []asset.Edge{{SrcID: "workflow-example", DstID: "role-a", EdgeType: "federated_access"}}
		got := map[string]string{}
		for _, f := range fixtures {
			got[f.ID] = probe(t.Context(), estate, f)
		}
		g := golden[l.Field]
		if *updateFieldOutputs {
			golden[l.Field] = recordFieldOutputs(t, l, g, got, keyOf)
			continue
		}
		require.NotNil(t, g, "field %s has no recorded outputs: run with -update-field-outputs", l.Field)
		require.Equal(t, upstreamVersions(l.Field), g.Versions,
			"field %s's outputs were recorded under other versions: run with -update-field-outputs", l.Field)
		for _, f := range fixtures {
			require.Equal(t, g.Outputs[f.ID], got[f.ID],
				"field %s moved for %s %+v without a version bump: append a Bump to enrichcache.Fields scoped to what the change reaches",
				l.Field, f.ID, keyOf[f.ID])
		}
		if g.Previous != nil {
			requireInScope(t, l.Field, g.Previous, g, keyOf)
		}
	}
	if *updateFieldOutputs {
		out, err := json.MarshalIndent(golden, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(fieldOutputsGolden, append(out, '\n'), 0o644))
	}
}

// recordFieldOutputs is the golden entry after an update: outputs under
// unchanged versions may not move (new fixtures are added); under moved
// versions the moved fixtures must lie in the new bumps' scopes.
func recordFieldOutputs(t *testing.T, l enrichcache.FieldLogic, g *fieldOutputs, got map[string]string, keyOf map[string]enrichcache.Key) *fieldOutputs {
	t.Helper()
	now := upstreamVersions(l.Field)
	if g == nil {
		return &fieldOutputs{Versions: now, Outputs: got}
	}
	if maps.Equal(now, g.Versions) {
		for id, out := range g.Outputs {
			if v, ok := got[id]; ok && v != out {
				require.Failf(t, "outputs moved without a bump", "field %s moved for %s: append a Bump to enrichcache.Fields first", l.Field, id)
			}
		}
		return &fieldOutputs{Versions: now, Outputs: got, Previous: g.Previous}
	}
	next := &fieldOutputs{Versions: now, Outputs: got, Previous: &fieldOutputs{Versions: g.Versions, Outputs: g.Outputs}}
	requireInScope(t, l.Field, next.Previous, next, keyOf)
	return next
}

// requireInScope fails a fixture whose output moved from before to after
// outside every scope of the bumps between their versions.
func requireInScope(t *testing.T, f enrichcache.Field, before, after *fieldOutputs, keyOf map[string]enrichcache.Key) {
	t.Helper()
	var scopes []enrichcache.Scope
	for field, v := range after.Versions {
		l, _ := enrichcache.Logic(field)
		for _, b := range l.Bumps {
			if b.Version > before.Versions[field] && b.Version <= v {
				scopes = append(scopes, b.Scope)
			}
		}
	}
	var outside []string
	for id, out := range after.Outputs {
		prev, ok := before.Outputs[id]
		if !ok || prev == out {
			continue
		}
		if !slices.ContainsFunc(scopes, func(s enrichcache.Scope) bool { return s.Matches(keyOf[id]) }) {
			outside = append(outside, id)
		}
	}
	slices.Sort(outside)
	require.Empty(t, outside, "field %s moved outside the scopes %+v of the bumps since %v", f, scopes, before.Versions)
}
