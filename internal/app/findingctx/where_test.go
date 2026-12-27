package findingctx

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

const testAccount = "123456789012"

func pkgFinding() finding.Finding {
	return finding.Finding{
		ID: "f-pkg", Source: "supply_chain", ResourceType: "package", ResourceID: "pkg:pypi/brotlicffi@1.2.0.1",
		ResourceName: "brotlicffi", Remediation: "Rebuild the image with brotlicffi 1.2.1.0. Then redeploy.",
		Metadata: map[string]string{"ecosystem": "PyPI", "package": "brotlicffi", "version": "1.2.0.1"},
	}
}

func images(tags ...string) []asset.InstalledImage {
	out := make([]asset.InstalledImage, len(tags))
	for i, tag := range tags {
		out[i] = asset.InstalledImage{
			ID: "image/" + tag, Repository: testAccount + ".dkr.ecr.us-east-2.amazonaws.com/team/api",
			Tag: tag, AccountID: testAccount, Region: "us-east-2", RunningKnown: true,
		}
	}
	return out
}

func installed(loc asset.Locations) FindingContext {
	return FindingContext{ContextPack: respond.ContextPack{Finding: pkgFinding()}, Installs: &loc, InstallsKnown: true}
}

// measured is an installs read with every other piece of "runs nowhere"
// evidence in place (no other runner, lineage absent), so a row built on it
// reads "no" the moment the one guard it names is removed.
func measured(loc asset.Locations) FindingContext {
	loc.OtherRunnersKnown = true
	fc := installed(loc)
	fc.SupplyChain = &respond.SupplyChainPath{DeployState: asset.DeployAbsent}
	return fc
}

func TestWhere_PackageNamesItsImages(t *testing.T) {
	fc := installed(asset.Locations{
		Images:     images("2.4.1", "2.3.0", "1.99.0"),
		RunningGap: "5 container runtimes have no workload inventory (3 EKS clusters, 2 Lambda functions)",
	})
	fc.Blast = respond.BlastSummary{UnmeasuredReason: "a package has no blast radius of its own; its reach is that of the workloads running it"}
	w := buildWhere(fc, false)

	assert.Equal(t, WhereKindPackage, w.Kind)
	assert.Equal(t, "Python package brotlicffi 1.2.0.1", w.What.Text)
	assert.Equal(t, "in 3 container images (team/api 1.99.0–2.4.1) in account "+testAccount+", us-east-2", w.Location.Text)
	require.Len(t, w.Location.Links, 3)
	assert.Equal(t, "team/api:2.4.1", w.Location.Links[0].Label)
	assert.Equal(t, WhereUnknown, w.Running.State)
	assert.Equal(t, "unknown: 5 container runtimes have no workload inventory (3 EKS clusters, 2 Lambda functions)", w.Running.Text)
	assert.Equal(t, WhereUnknown, w.Blast.State)
	assert.Equal(t, "unknown: a package has no blast radius of its own; its reach is that of the workloads running it; 3 container images ship it", w.Blast.Text)
	assert.Equal(t, "Rebuild the image with brotlicffi 1.2.1.0.", w.Fix.Text)
}

// Each row is a degraded input that must read as unknown, never as a clean
// "no": removing the guard it names turns the row's state to no.
func TestWhere_PackageDegradedInputIsUnknown(t *testing.T) {
	cases := []struct {
		name string
		fc   FindingContext
		line func(Where) WhereLine
		has  string
	}{
		{"installs unread", FindingContext{ContextPack: respond.ContextPack{Finding: pkgFinding()}},
			func(w Where) WhereLine { return w.Location }, "could not be read"},
		{"installs unread, no lineage", FindingContext{ContextPack: respond.ContextPack{Finding: pkgFinding()}},
			func(w Where) WhereLine { return w.Running }, "neither its install locations nor its deployment lineage"},
		{"no image ships it", installed(asset.Locations{}),
			func(w Where) WhereLine { return w.Location }, "no container image or host"},
		{"no image, hosts unread", installed(asset.Locations{}),
			func(w Where) WhereLine { return w.Running }, "hosts that run it without an image were not read"},
		{"no image runs, but hosts run it", installed(asset.Locations{Images: images("1"), OtherRunnersKnown: true, OtherRunners: 2}),
			func(w Where) WhereLine { return w.Running }, "the 2 hosts that have it"},
		{"no image runs, lineage unread", installed(asset.Locations{Images: images("1"), OtherRunnersKnown: true}),
			func(w Where) WhereLine { return w.Running }, "deployment lineage could not be read"},
		{"no image runs, deploy state unknown", func() FindingContext {
			fc := installed(asset.Locations{Images: images("1"), OtherRunnersKnown: true})
			fc.SupplyChain = &respond.SupplyChainPath{DeployState: asset.DeployUnknown, InventoryGap: "1 container runtime has no workload inventory (1 EKS cluster)"}
			return fc
		}(), func(w Where) WhereLine { return w.Running }, "no image runs, but 1 container runtime"},
		{"inventory gap", measured(asset.Locations{Images: images("1"), RunningGap: "1 container runtime has no workload inventory (1 EKS cluster)"}),
			func(w Where) WhereLine { return w.Running }, "1 EKS cluster"},
		{"workload read cut short", measured(asset.Locations{Images: images("1"), RunningTruncated: true}),
			func(w Where) WhereLine { return w.Running }, "cut short"},
		{"an image's workloads unread", measured(asset.Locations{Images: func() []asset.InstalledImage {
			ims := images("1", "2")
			ims[1].RunningKnown = false
			return ims
		}()}), func(w Where) WhereLine { return w.Running }, "did not cover every image"},
		{"image list truncated", measured(asset.Locations{Images: images("1"), Truncated: true}),
			func(w Where) WhereLine { return w.Running }, "only the first 1 images"},
		{"lineage unread, exposure unknown", installed(asset.Locations{Images: images("1")}),
			func(w Where) WhereLine { return w.Exposure }, "deployment lineage could not be read"},
		{"deploy state unknown, exposure unknown", func() FindingContext {
			fc := installed(asset.Locations{Images: images("1")})
			fc.SupplyChain = &respond.SupplyChainPath{DeployState: asset.DeployUnknown}
			return fc
		}(), func(w Where) WhereLine { return w.Exposure }, "where it runs is unknown"},
		{"blast zero is a floor", func() FindingContext {
			fc := installed(asset.Locations{Images: images("1")})
			fc.Blast = respond.BlastSummary{Known: true, LowerBound: "AWS grants are not modelled"}
			return fc
		}(), func(w Where) WhereLine { return w.Blast }, "that is a lower bound: AWS grants are not modelled"},
		{"blast walk failed", installed(asset.Locations{Images: images("1")}),
			func(w Where) WhereLine { return w.Blast }, "walk failed"},
		{"no SBOM read", func() FindingContext {
			fc := installed(asset.Locations{Images: images("1")})
			fc.SupplyChain = &respond.SupplyChainPath{SBOMKnown: true, SBOM: asset.RepoSBOMCoverage{Unread: 40}, RepoRead: respond.LineageUnknown}
			return fc
		}(), func(w Where) WhereLine { return w.Origin }, "no repository SBOM has been read (40 unread)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := c.line(buildWhere(c.fc, false))
			assert.Equal(t, WhereUnknown, l.State, l.Text)
			assert.True(t, strings.HasPrefix(l.Text, "unknown: "), l.Text)
			assert.Contains(t, l.Text, c.has)
		})
	}
}

func TestWhere_PackageRunsAndIsBuiltFromARepository(t *testing.T) {
	ims := images("2.0")
	ims[0].RunningCount = 2
	ims[0].Running = []asset.RunningWorkload{{ID: "pod-1", Name: "api"}}
	ims[0].Owners = []asset.ImageOwner{{ID: "org/api", Name: "org/api", Provenance: "image_ref", Confidence: "medium"}}
	fc := installed(asset.Locations{Images: ims})
	fc.SupplyChain = &respond.SupplyChainPath{ExposureKnown: true, ExposureTier: asset.PublicAccessConfirmed}
	w := buildWhere(fc, false)

	assert.Equal(t, WhereYes, w.Running.State)
	assert.Equal(t, "yes: 1 of the images runs in workloads", w.Running.Text)
	assert.Equal(t, []WhereLink{{Label: "api", Kind: WhereLinkAsset, ID: "pod-1"}}, w.Running.Links)
	assert.Equal(t, WhereYes, w.Exposure.State)
	assert.Equal(t, "linked to org/api (a file in org/api names this image; medium confidence)", w.Origin.Text)
	assert.NotContains(t, w.Origin.Text, "build")

	ims[0].Owners = []asset.ImageOwner{{ID: "org/api", Name: "org/api", Provenance: "tag_commit", Confidence: "medium",
		Commit: "0123456789abcdef0123456789abcdef01234567", OCISource: "agrees"}}
	w = buildWhere(installed(asset.Locations{Images: ims}), false)
	assert.Equal(t, "linked to org/api (the image tag is a commit of org/api, commit 0123456789ab, which the image's OCI source annotation also names; medium confidence)", w.Origin.Text)

	// A real no needs every image measured, no other runner and the lineage
	// saying absent.
	none := installed(asset.Locations{Images: images("2.0"), OtherRunnersKnown: true})
	none.SupplyChain = &respond.SupplyChainPath{DeployState: asset.DeployAbsent}
	assert.Equal(t, WhereNo, buildWhere(none, false).Running.State)
	assert.Equal(t, "no: no workload runs any of these images", buildWhere(none, false).Running.Text)
}

func TestWhere_OwnerWithUnrecordedProvenanceClaimsNoBuild(t *testing.T) {
	ims := images("1")
	ims[0].Owners = []asset.ImageOwner{{ID: "org/x", Name: "org/x", Provenance: "defined_in"}}
	w := buildWhere(installed(asset.Locations{Images: ims}), false)
	assert.Equal(t, "linked to org/x (a link whose derivation is not recorded)", w.Origin.Text)
}

// For an account-limited caller nothing the estate-wide lineage alone
// answers is shown: no repository, workload, count or tier from it.
func TestWhere_ScopedCallerSeesNoLineage(t *testing.T) {
	fc := installed(asset.Locations{Images: images("1"), OtherRunnersKnown: true, OwnersWithheld: true})
	fc.SupplyChain = &respond.SupplyChainPath{
		RepoIDs: []string{"org/secret-repo"}, Workloads: []respond.WorkloadSummary{{ID: "arn:other-account:svc"}},
		Running: 3, DeployState: asset.DeployDeployed, ExposureKnown: true, ExposureTier: asset.PublicAccessConfirmed,
	}
	w := buildWhere(fc, true)
	for name, l := range map[string]WhereLine{"running": w.Running, "exposure": w.Exposure, "origin": w.Origin} {
		assert.Equal(t, WhereUnknown, l.State, name)
		assert.NotContains(t, l.Text, "org/secret-repo", name)
		assert.Empty(t, l.Links, name)
	}
	unscoped := buildWhere(fc, false)
	assert.Equal(t, WhereYes, unscoped.Running.State, "the same context unscoped does use the lineage")
}

func TestWhere_CloudResource(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding: finding.Finding{
			Source: "cspm", ResourceType: "lambda_function", ResourceID: "arn:fn", ResourceName: "webhook",
			Region: "eu-central-1", Remediation: "Remove the public statement.", OwnerSource: "none",
		},
		Exposure:   respond.ExposureFlags{InternetFacing: true, PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessConfirmed},
		Blast:      respond.BlastSummary{Known: true, Count: 4, ByType: map[string]int{"iam_role": 3, "s3_bucket": 1}, LowerBound: "AWS grants are not modelled"},
		Provenance: respond.Provenance{Connector: "aws", AccountID: testAccount, Region: "eu-central-1", AgeBucket: "new"},
	}}
	w := buildWhere(fc, false)

	assert.Equal(t, WhereKindCloud, w.Kind)
	assert.Equal(t, "Lambda function webhook", w.What.Text)
	assert.Equal(t, "in AWS account "+testAccount+", eu-central-1", w.Location.Text)
	assert.Equal(t, "unknown: it is present in the inventory, but no run state is recorded for it", w.Running.Text)
	assert.Equal(t, "yes: internet-exposed (confirmed)", w.Exposure.Text)
	assert.Equal(t, "reaches at least 4 other assets (3 IAM roles, 1 S3 bucket); a lower bound: AWS grants are not modelled", w.Blast.Text)
	assert.Equal(t, WhereUnknown, w.Origin.State)
	assert.Equal(t, WhereUnknown, w.Owner.State)
	assert.Contains(t, w.Owner.Text, "unowned")
	assert.Equal(t, WhereUnknown, w.Environment.State)
}

// An exposure finding on a resource whose exposure edges grade it possible is
// possible public access: the Where line and the narrative never call it
// confirmed or observed.
func TestWhere_ExposureFindingOnPossibleTierIsPossible(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding: finding.Finding{
			Source: "cspm", ResourceType: "load_balancer", ResourceID: "arn:lb", ResourceName: "web",
			Title: "ALB is internet-facing",
		},
		Exposure: respond.ExposureFlags{InternetFacing: true, PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible},
		Blast:    respond.BlastSummary{Known: true},
	}}
	w := buildWhere(fc, false)
	assert.Equal(t, WherePossible, w.Exposure.State)
	assert.Contains(t, w.Exposure.Text, "not confirmed")
	assert.NotContains(t, w.Exposure.Text, "(confirmed)")

	n := buildNarrative(fc.ContextPack)
	assert.Contains(t, n, "graded possible, not confirmed")
	assert.NotContains(t, n, "provides evidence of public access")
}

func TestWhere_CloudIdentityIsNotAWorkload(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding:    finding.Finding{Source: "cspm", Type: "ciem_privesc", ResourceType: "iam_role", ResourceID: "arn:role", ResourceName: "deploy-role"},
		Exposure:   respond.ExposureFlags{PeersKnown: true, EdgeUnknown: asset.ExposureUnknownNoSweep},
		Provenance: respond.Provenance{Connector: "aws", AccountID: testAccount, Region: "global", SourceRepo: "org/infra", SourceConfidence: "medium", SourceReason: "matched by name"},
	}}
	w := buildWhere(fc, false)

	assert.Equal(t, "IAM role deploy-role", w.What.Text)
	assert.Equal(t, "in AWS account "+testAccount+", global (not tied to a region)", w.Location.Text)
	assert.Equal(t, WhereNotApplicable, w.Running.State)
	assert.Equal(t, "does not apply: an IAM role is not a workload", w.Running.Text, "an unknown age claims no presence")
	assert.Equal(t, "unknown: no recent correlation sweep has evaluated it", w.Exposure.Text)
	assert.Equal(t, "unknown: the blast-radius walk failed", w.Blast.Text)
	assert.Equal(t, "org/infra, the repository that deploys it (medium confidence: matched by name)", w.Origin.Text)
}

func TestWhere_IaC(t *testing.T) {
	f := finding.Finding{
		Source: "iac", ResourceType: "github_repo", ResourceID: "org/storage", ResourceName: "storage",
		Metadata: map[string]string{"iac_file": "k8s/pod.yaml", "iac_line": "12", "iac_resource": "Pod/web", "iac_asset_type": "k8s_pod"},
	}
	unlinked := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}, CodeLinksKnown: true}, false)
	assert.Equal(t, WhereKindIaC, unlinked.Kind)
	assert.Equal(t, "Kubernetes pod Pod/web declared in code", unlinked.What.Text)
	assert.Equal(t, "in repository org/storage, file k8s/pod.yaml line 12", unlinked.Location.Text)
	assert.Equal(t, WhereUnknown, unlinked.Running.State)
	assert.Equal(t, WhereUnknown, unlinked.Exposure.State)

	unread := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}}, false)
	assert.Contains(t, unread.Running.Text, "could not be read")

	linked := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}, CodeLinksKnown: true,
		CodeLinks: []CodeLink{{FindingID: "live-1", Resource: "arn:pod"}}}, false)
	assert.Equal(t, WhereYes, linked.Running.State)
	assert.Equal(t, "yes: deployed; 1 live finding of the same check is on resources it declares, 1 open", linked.Running.Text)
	assert.Equal(t, []WhereLink{{Label: "arn:pod", Kind: WhereLinkFinding, ID: "live-1"}}, linked.Running.Links)
}

func TestWhere_CloudFindingDeclaredInCode(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{Finding: finding.Finding{Source: "cspm", ResourceType: "s3_bucket", ResourceID: "b"}},
		CodeLinksKnown: true, CodeLinks: []CodeLink{{FindingID: "iac-1", Source: "iac", Repo: "org/infra", File: "s3.tf", Line: 4}}}
	w := buildWhere(fc, false)
	assert.Equal(t, "declared in code in org/infra, file s3.tf line 4", w.Origin.Text)
	assert.Equal(t, WhereLinkFinding, w.Origin.Links[1].Kind)
}

func TestWhere_GitHubWorkflow(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding: finding.Finding{Source: "cspm", ResourceType: "github_workflow", ResourceID: "wf-1",
			ResourceName: "org/app/.github/workflows/ci.yml", Metadata: map[string]string{"workflow_path": ".github/workflows/ci.yml"}},
		Exposure: respond.ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessNone},
		Blast:    respond.BlastSummary{Known: true},
	}}
	w := buildWhere(fc, false)
	assert.Equal(t, WhereKindGitHub, w.Kind)
	assert.Equal(t, "in GitHub repository org/app, .github/workflows/ci.yml", w.Location.Text)
	assert.Equal(t, WhereNotApplicable, w.Running.State)
	assert.Equal(t, "no: no internet exposure was found", w.Exposure.Text)
	assert.Equal(t, "no: reaches no other asset", w.Blast.Text)
	assert.Equal(t, "the repository itself: org/app", w.Origin.Text)
}

func TestWhere_Secret(t *testing.T) {
	f := finding.Finding{Source: "ghas_secrets", Title: "Exposed secret: AWS Access Key", ResourceType: "github_repo", ResourceID: "org/app"}
	cases := map[string]WhereState{finding.SecretValidityActive: WhereYes, finding.SecretValidityInactive: WhereNo, "": WhereUnknown}
	for validity, want := range cases {
		f.Metadata = map[string]string{finding.SecretValidityKey: validity}
		w := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}}, false)
		assert.Equal(t, WhereKindSecret, w.Kind)
		assert.Equal(t, "A leaked AWS Access Key secret", w.What.Text)
		assert.Equal(t, "in GitHub repository org/app", w.Location.Text)
		assert.Equal(t, want, w.Running.State, validity)
	}
}

func cloudRun(rt string, age string, runtime map[string]string) WhereLine {
	return buildWhere(FindingContext{ContextPack: respond.ContextPack{
		Finding:     finding.Finding{Source: "cspm", ResourceType: rt, ResourceID: "r"},
		Provenance:  respond.Provenance{AgeBucket: age},
		SeedRuntime: runtime,
	}}, false).Running
}

// Running is answered only from the resource's own run state.
func TestWhere_CloudRunningNeedsRunState(t *testing.T) {
	cases := []struct {
		name, rt, age string
		runtime       map[string]string
		want          WhereState
		has           string
	}{
		{"running instance", "ec2_instance", "established", map[string]string{"state": "running"}, WhereYes, "state is running"},
		{"stopped instance", "ec2_instance", "established", map[string]string{"state": "stopped"}, WhereNo, "state is stopped"},
		{"instance without a state", "ec2_instance", "new", nil, WhereUnknown, "no run state is recorded"},
		{"unknown age", "ec2_instance", "", map[string]string{"state": "running"}, WhereUnknown, "when it was last seen is not known"},
		{"stale", "ec2_instance", "stale", map[string]string{"state": "running"}, WhereUnknown, "not seen in recent syncs"},
		{"zero replicas", "k8s_deployment", "new", map[string]string{"replicas": "0", "available_replicas": "0"}, WhereNo, "scaled to zero"},
		{"replicas available", "k8s_deployment", "new", map[string]string{"replicas": "3", "available_replicas": "2"}, WhereYes, "2 of 3 replicas"},
		{"replicas wanted, none ready", "k8s_deployment", "new", map[string]string{"replicas": "3", "available_replicas": "0"}, WhereUnknown, "none of its 3 replicas is ready; whether its pods run is not known"},
		{"statefulset, none ready", "k8s_statefulset", "new", map[string]string{"replicas": "1", "available_replicas": "0"}, WhereUnknown, "none of its 1 replica is ready"},
		{"statefulset scaled to zero", "k8s_statefulset", "new", map[string]string{"replicas": "0"}, WhereNo, "scaled to zero"},
		{"daemonset available", "k8s_daemonset", "new", map[string]string{"desired_scheduled": "4", "available_replicas": "4"}, WhereYes, "4 pods available"},
		{"daemonset scheduled, none ready", "k8s_daemonset", "new", map[string]string{"desired_scheduled": "4", "available_replicas": "0"}, WhereUnknown, "none of its 4 scheduled pods is ready"},
		{"daemonset on no node", "k8s_daemonset", "new", map[string]string{"desired_scheduled": "0", "available_replicas": "0"}, WhereNo, "scheduled on no node"},
		{"finished job", "k8s_job", "new", map[string]string{"active": "0", "succeeded": "1"}, WhereNo, "finished"},
		{"finished pod", "k8s_pod", "new", map[string]string{"phase": "Succeeded"}, WhereNo, "finished"},
		{"ecs service scaled to zero", "ecs_service", "new", map[string]string{"desired_count": "0"}, WhereNo, "desired task count is zero"},
		{"lambda", "lambda_function", "new", nil, WhereUnknown, "present in the inventory"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := cloudRun(c.rt, c.age, c.runtime)
			assert.Equal(t, c.want, l.State, l.Text)
			assert.Contains(t, l.Text, c.has)
			assert.NotContains(t, l.Text, "latest sync")
		})
	}
}

func TestWhere_CodeScanningAlert(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding:  finding.Finding{Source: "ghas_code_scanning", Type: "code_vulnerability", Title: "SQL injection", ResourceType: "github_repo", ResourceID: "org/app"},
		Exposure: respond.ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessNone},
	}}
	w := buildWhere(fc, false)
	assert.Equal(t, WhereKindCode, w.Kind)
	assert.Equal(t, "A flaw in source code: SQL injection", w.What.Text)
	assert.Equal(t, WhereUnknown, w.Running.State, "not 'does not apply': the code may well be deployed")
	assert.Equal(t, WhereUnknown, w.Exposure.State, "the repository node's 'not exposed' is not the code's")
	assert.Equal(t, "the repository itself: org/app", w.Origin.Text)
}

// No line of any kind is ever blank, and every line's text opens with the
// word its state stands for, whatever the context lacks.
func TestWhere_NoLineIsBlank(t *testing.T) {
	kinds := []finding.Finding{
		pkgFinding(),
		{ResourceType: "container_image", ResourceID: "image/x"},
		{Source: "cspm", ResourceType: "iam_user"},
		{Source: "cspm", ResourceType: "ec2_instance", ResourceID: "i-1"},
		{Source: "iac", ResourceID: "org/r"},
		{ResourceType: "github_repo", ResourceID: "org/r"},
		{Source: "ghas_secrets", ResourceID: "org/r"},
		{Source: "ghas_code_scanning", Type: "code_vulnerability", ResourceID: "org/r"},
		{},
	}
	prefix := map[WhereState]string{WhereUnknown: "unknown: ", WherePossible: "possibly: ", WhereNo: "no: ", WhereNotApplicable: "does not apply: "}
	contexts := func(f finding.Finding) []FindingContext {
		return []FindingContext{
			{ContextPack: respond.ContextPack{Finding: f}},
			{ContextPack: respond.ContextPack{Finding: f, Exposure: respond.ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}}},
		}
	}
	for _, f := range kinds {
		for _, fc := range contexts(f) {
			w := buildWhere(fc, false)
			v := reflect.ValueOf(w)
			for i := 0; i < v.NumField(); i++ {
				l, ok := v.Field(i).Interface().(WhereLine)
				if !ok {
					continue
				}
				name := v.Type().Field(i).Name
				assert.NotEmpty(t, l.Text, "%s %s", w.Kind, name)
				assert.NotEmpty(t, l.State, "%s %s", w.Kind, name)
				assert.LessOrEqual(t, len(l.Links), maxWhereLinks)
				if p, ok := prefix[l.State]; ok {
					assert.True(t, strings.HasPrefix(l.Text, p), "%s %s: %q has state %s", w.Kind, name, l.Text, l.State)
				}
				if strings.HasPrefix(l.Text, "unknown") {
					assert.Equal(t, WhereUnknown, l.State, "%s %s", w.Kind, name)
				}
			}
		}
	}
}

type fakeInstalls struct {
	loc    asset.Locations
	err    error
	filter asset.LocationsFilter
	calls  int

	exposure    map[string]asset.ExposureAssessment
	exposureErr error
	exposureIDs []string
}

func (f *fakeInstalls) Locations(_ context.Context, _ string, filter asset.LocationsFilter) (asset.Locations, error) {
	f.calls++
	f.filter = filter
	return f.loc, f.err
}

func (f *fakeInstalls) ExposureAssessByIDs(_ context.Context, ids []string) (map[string]asset.ExposureAssessment, error) {
	f.exposureIDs = ids
	return f.exposure, f.exposureErr
}

func TestContext_InstallsReadOnlyForPackagesAndScoped(t *testing.T) {
	inst := &fakeInstalls{loc: asset.Locations{Images: images("1")}}
	s := NewService(fakeFindings{f: pkgFinding()}, fakeContext{pack: respond.ContextPack{Finding: pkgFinding()}}, fakeReason{}, fakeFactors{}).WithInstalls(inst)
	scope, ok := estatescope.New([]string{testAccount})
	require.True(t, ok)

	fc, err := s.Context(estatescope.With(context.Background(), scope), "f-pkg")
	require.NoError(t, err)
	assert.True(t, fc.InstallsKnown)
	assert.Equal(t, []string{testAccount}, inst.filter.AccountIn, "an account-limited caller sees only its images")
	assert.Contains(t, fc.Where.Location.Text, "in 1 container image")

	// A scope of no accounts reads nothing: an empty AccountIn would be no limit.
	calls := inst.calls
	fc, err = s.Context(estatescope.With(context.Background(), estatescope.Scope{}), "f-pkg")
	require.NoError(t, err)
	assert.Equal(t, calls, inst.calls, "no installs read for a scope of no accounts")
	assert.False(t, fc.InstallsKnown)
	assert.Equal(t, WhereUnknown, fc.Where.Location.State)

	inst.err = errors.New("boom")
	fc, err = s.Context(context.Background(), "f-pkg")
	require.NoError(t, err, "a failed installs read degrades, it does not fail the page")
	assert.False(t, fc.InstallsKnown)
	assert.Equal(t, WhereUnknown, fc.Where.Location.State)

	cloud := finding.Finding{ResourceType: "s3_bucket", ResourceID: "b"}
	calls = inst.calls
	_, err = NewService(fakeFindings{f: cloud}, fakeContext{pack: respond.ContextPack{Finding: cloud}}, fakeReason{}, fakeFactors{}).WithInstalls(inst).Context(context.Background(), "x")
	require.NoError(t, err)
	assert.Equal(t, calls, inst.calls, "no installs read for a finding that is not a package or image")
}

func TestWhere_ResponseCarriesEveryLine(t *testing.T) {
	fc := installed(asset.Locations{Images: images("1")})
	fc.Where = buildWhere(fc, false)
	resp := ToResponse(fc)
	assert.Equal(t, WhereKindPackage, resp.Where.Kind)
	assert.Equal(t, fc.Where.Location.Text, resp.Where.Location.Text)
	assert.Equal(t, "asset", resp.Where.Location.Links[0].Kind)
	assert.Equal(t, string(WhereUnknown), resp.Where.Running.State, "no lineage read: unknown, not no")
}

func TestWhereText(t *testing.T) {
	assert.Equal(t, "team/api", imageRepoName(testAccount+".dkr.ecr.us-east-2.amazonaws.com/team/api"))
	assert.Equal(t, "library/nginx", imageRepoName("library/nginx"))
	assert.True(t, versionLess("1.99.0", "1.100.0"))
	assert.Equal(t, "Go module example.com/m v1.2.3", packageWhat(finding.Finding{ResourceID: "pkg:golang/example.com/m@v1.2.3"}))
	assert.Equal(t, "Debian package openssl 3.0", packageWhat(finding.Finding{ResourceID: "pkg:deb/debian/x@1", Metadata: map[string]string{"ecosystem": "Debian:12", "package": "openssl", "version": "3.0"}}))
	for _, tc := range []struct{ purl, meta, want string }{
		{"pkg:deb/ubuntu/linux-image-6.17.0-1019-aws@6.17.0-1019.19~24.04.1?arch=amd64", "", "Ubuntu package linux-image-6.17.0-1019-aws 6.17.0-1019.19~24.04.1"},
		{"pkg:deb/debian/openssl@3.0.15-1", "", "Debian package openssl 3.0.15-1"},
		{"pkg:apk/alpine/busybox@1.36.1-r2", "", "Alpine package busybox 1.36.1-r2"},
		{"pkg:rpm/redhat/openssl@3.0.7", "", "RPM package redhat/openssl 3.0.7"},
		{"pkg:deb/ubuntu/libc6@2.35", "Ubuntu:22.04", "Ubuntu package libc6 2.35"},
		{"pkg:maven/org.apache/commons@1.2", "", "Java package org.apache/commons 1.2"},
	} {
		f := finding.Finding{ResourceID: tc.purl}
		if tc.meta != "" {
			f.Metadata = map[string]string{"ecosystem": tc.meta}
		}
		assert.Equal(t, tc.want, packageWhat(f), tc.purl)
	}
	assert.Equal(t, "an S3 bucket", article("S3 bucket"))
	assert.Equal(t, "a Lambda function", article("Lambda function"))
	assert.Equal(t, "an IAM role", article(typeNoun("iam_role")))
	assert.Equal(t, "a, b, c and 2 more", listSome([]string{"a", "b", "c", "d", "e"}))
	assert.Equal(t, "Fix it now.", firstSentence("Fix it now. Then check."))
}

// A security group's exposure line names its exposed member instead of
// "unknown: no exposure rule covers this kind of resource".
func TestWhere_SecurityGroupNamesItsExposedMember(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding: finding.Finding{Source: "cspm", ResourceType: "security_group", ResourceID: "sg-1", Title: "SSH open to the world"},
		Exposure: respond.ExposureFlags{PeersKnown: true, EdgeUnknown: asset.ExposureUnknownNotEvaluated,
			MemberTier: asset.PublicAccessConfirmed, MemberExposed: []string{"i-1"}},
		Blast: respond.BlastSummary{Known: true},
	}}
	w := buildWhere(fc, false)
	assert.Equal(t, WhereYes, w.Exposure.State)
	assert.Equal(t, "yes: a resource in the group is internet-exposed (confirmed)", w.Exposure.Text)
	assert.Equal(t, []WhereLink{{Label: "i-1", Kind: WhereLinkAsset, ID: "i-1"}}, w.Exposure.Links)

	fc.Exposure.MemberTier, fc.Exposure.MemberComplete = asset.PublicAccessPossible, true
	assert.Equal(t, "possibly: a resource in the group allows internet access, but no path is confirmed", buildWhere(fc, false).Exposure.Text)
	fc.Exposure.MemberComplete = false
	assert.Equal(t, "possibly: a resource in the group allows internet access (not every member was read)", buildWhere(fc, false).Exposure.Text,
		"a partial read claims nothing about the members it did not read")

	fc.Exposure.MemberTier, fc.Exposure.MemberExposed = "", nil
	assert.Equal(t, WhereUnknown, buildWhere(fc, false).Exposure.State, "no exposed member is still unknown")
}

// A package whose must-fix reason rests on a modeled internet path, run by
// workloads the lineage read grades possible, is possibly exposed: the modeled
// path can rest on a possible-tier entry alone, so it is never a confident yes.
func TestWhere_PackageOnPossibleTierWithModeledPathIsPossible(t *testing.T) {
	fc := installed(asset.Locations{Images: images("2.0")})
	fc.Finding.MustFixClass = "must_fix"
	fc.Finding.MustFixReason = "vulnerable package deployed to a workload with a modeled internet path (supply-chain lineage)"
	require.True(t, transitivelyReachable(fc.Finding), "the reason is the one the audit saw")
	fc.SupplyChain = &respond.SupplyChainPath{ExposureKnown: true, ExposureTier: asset.PublicAccessPossible,
		Workloads: []respond.WorkloadSummary{{ID: "svc/api"}}}
	fc.Exposure = respond.ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}

	w := buildWhere(fc, false)
	assert.Equal(t, WherePossible, w.Exposure.State)
	assert.Equal(t, "possibly: a workload running it allows internet access, but no path is confirmed", w.Exposure.Text)

	fc.SupplyChain.ExposureTier = respond.ExposureModeledPath
	fc.Exposure.EdgeTier = respond.ExposureModeledPath
	assert.Equal(t, WhereYes, buildWhere(fc, false).Exposure.State, "a path no graded tier contradicts still reads yes")
}
