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

func TestWhere_PackageNamesItsImages(t *testing.T) {
	fc := installed(asset.Locations{
		Images:     images("2.4.1", "2.3.0", "1.99.0"),
		RunningGap: "5 container runtimes have no workload inventory (3 EKS clusters, 2 Lambda functions)",
	})
	fc.Blast = respond.BlastSummary{UnmeasuredReason: "a package has no blast radius of its own; its reach is that of the workloads running it"}
	w := buildWhere(fc)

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
			func(w Where) WhereLine { return w.Running }, "could not be read"},
		{"no image ships it", installed(asset.Locations{}),
			func(w Where) WhereLine { return w.Location }, "no container image or host"},
		{"no image, so no workload", installed(asset.Locations{}),
			func(w Where) WhereLine { return w.Running }, "no container image ships it"},
		{"inventory gap", installed(asset.Locations{Images: images("1"), RunningGap: "1 container runtime has no workload inventory (1 EKS cluster)"}),
			func(w Where) WhereLine { return w.Running }, "1 EKS cluster"},
		{"workload read cut short", installed(asset.Locations{Images: images("1"), RunningTruncated: true}),
			func(w Where) WhereLine { return w.Running }, "cut short"},
		{"an image's workloads unread", installed(asset.Locations{Images: func() []asset.InstalledImage {
			ims := images("1", "2")
			ims[1].RunningKnown = false
			return ims
		}()}), func(w Where) WhereLine { return w.Running }, "did not cover every image"},
		{"image list truncated", installed(asset.Locations{Images: images("1"), Truncated: true}),
			func(w Where) WhereLine { return w.Running }, "only the first 1 images"},
		{"lineage exposure unknown", installed(asset.Locations{Images: images("1")}),
			func(w Where) WhereLine { return w.Exposure }, "not measured"},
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
			l := c.line(buildWhere(c.fc))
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
	ims[0].Owners = []asset.ImageOwner{{ID: "org/api", Name: "org/api"}}
	fc := installed(asset.Locations{Images: ims})
	fc.SupplyChain = &respond.SupplyChainPath{ExposureKnown: true, ExposureTier: asset.PublicAccessConfirmed}
	w := buildWhere(fc)

	assert.Equal(t, WhereYes, w.Running.State)
	assert.Equal(t, "yes: 1 of the images runs in workloads", w.Running.Text)
	assert.Equal(t, []WhereLink{{Label: "api", Kind: WhereLinkAsset, ID: "pod-1"}}, w.Running.Links)
	assert.Equal(t, WhereYes, w.Exposure.State)
	assert.Equal(t, "built from org/api (linked by the image's build provenance)", w.Origin.Text)
	assert.Equal(t, WhereNo, buildWhere(installed(asset.Locations{Images: images("2.0")})).Running.State,
		"every image measured with no workload is a real no")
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
	w := buildWhere(fc)

	assert.Equal(t, WhereKindCloud, w.Kind)
	assert.Equal(t, "Lambda function webhook", w.What.Text)
	assert.Equal(t, "in AWS account "+testAccount+", eu-central-1", w.Location.Text)
	assert.Equal(t, "yes: it was present in the latest sync", w.Running.Text)
	assert.Equal(t, "yes: internet-exposed (confirmed)", w.Exposure.Text)
	assert.Equal(t, "reaches at least 4 other assets (3 IAM roles, 1 S3 bucket); a lower bound: AWS grants are not modelled", w.Blast.Text)
	assert.Equal(t, WhereUnknown, w.Origin.State)
	assert.Equal(t, WhereUnknown, w.Owner.State)
	assert.Contains(t, w.Owner.Text, "unowned")
	assert.Equal(t, WhereUnknown, w.Environment.State)
}

func TestWhere_CloudIdentityIsNotAWorkload(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{
		Finding:    finding.Finding{Source: "cspm", Type: "ciem_privesc", ResourceType: "iam_role", ResourceID: "arn:role", ResourceName: "deploy-role"},
		Exposure:   respond.ExposureFlags{PeersKnown: true, EdgeUnknown: asset.ExposureUnknownNoSweep},
		Provenance: respond.Provenance{Connector: "aws", AccountID: testAccount, Region: "global", SourceRepo: "org/infra", SourceConfidence: "medium", SourceReason: "matched by name"},
	}}
	w := buildWhere(fc)

	assert.Equal(t, "IAM role deploy-role", w.What.Text)
	assert.Equal(t, "in AWS account "+testAccount+", global (not tied to a region)", w.Location.Text)
	assert.Equal(t, WhereNotApplicable, w.Running.State)
	assert.Equal(t, "does not apply: an IAM role is not a workload", w.Running.Text)
	assert.Equal(t, "unknown: no recent correlation sweep has evaluated it", w.Exposure.Text)
	assert.Equal(t, "unknown: the blast-radius walk failed", w.Blast.Text)
	assert.Equal(t, "org/infra, the repository that deploys it (medium confidence: matched by name)", w.Origin.Text)
}

func TestWhere_IaC(t *testing.T) {
	f := finding.Finding{
		Source: "iac", ResourceType: "github_repo", ResourceID: "org/storage", ResourceName: "storage",
		Metadata: map[string]string{"iac_file": "k8s/pod.yaml", "iac_line": "12", "iac_resource": "Pod/web", "iac_asset_type": "k8s_pod"},
	}
	unlinked := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}, CodeLinksKnown: true})
	assert.Equal(t, WhereKindIaC, unlinked.Kind)
	assert.Equal(t, "Kubernetes pod Pod/web declared in code", unlinked.What.Text)
	assert.Equal(t, "in repository org/storage, file k8s/pod.yaml line 12", unlinked.Location.Text)
	assert.Equal(t, WhereUnknown, unlinked.Running.State)
	assert.Equal(t, WhereUnknown, unlinked.Exposure.State)

	unread := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}})
	assert.Contains(t, unread.Running.Text, "could not be read")

	linked := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}, CodeLinksKnown: true,
		CodeLinks: []CodeLink{{FindingID: "live-1", Resource: "arn:pod"}}})
	assert.Equal(t, WhereYes, linked.Running.State)
	assert.Equal(t, []WhereLink{{Label: "arn:pod", Kind: WhereLinkFinding, ID: "live-1"}}, linked.Running.Links)
}

func TestWhere_CloudFindingDeclaredInCode(t *testing.T) {
	fc := FindingContext{ContextPack: respond.ContextPack{Finding: finding.Finding{Source: "cspm", ResourceType: "s3_bucket", ResourceID: "b"}},
		CodeLinksKnown: true, CodeLinks: []CodeLink{{FindingID: "iac-1", Source: "iac", Repo: "org/infra", File: "s3.tf", Line: 4}}}
	w := buildWhere(fc)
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
	w := buildWhere(fc)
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
		w := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}})
		assert.Equal(t, WhereKindSecret, w.Kind)
		assert.Equal(t, "A leaked AWS Access Key secret", w.What.Text)
		assert.Equal(t, "in GitHub repository org/app", w.Location.Text)
		assert.Equal(t, want, w.Running.State, validity)
	}
}

// No line of any kind is ever blank, whatever the context lacks.
func TestWhere_NoLineIsBlank(t *testing.T) {
	kinds := []finding.Finding{
		pkgFinding(),
		{ResourceType: "container_image", ResourceID: "image/x"},
		{Source: "cspm", ResourceType: "iam_user"},
		{Source: "iac", ResourceID: "org/r"},
		{ResourceType: "github_repo", ResourceID: "org/r"},
		{Source: "ghas_secrets", ResourceID: "org/r"},
		{},
	}
	for _, f := range kinds {
		w := buildWhere(FindingContext{ContextPack: respond.ContextPack{Finding: f}})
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
		}
	}
}

type fakeInstalls struct {
	loc    asset.Locations
	err    error
	filter asset.LocationsFilter
	calls  int
}

func (f *fakeInstalls) Locations(_ context.Context, _ string, filter asset.LocationsFilter) (asset.Locations, error) {
	f.calls++
	f.filter = filter
	return f.loc, f.err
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

	inst.err = errors.New("boom")
	fc, err = s.Context(context.Background(), "f-pkg")
	require.NoError(t, err, "a failed installs read degrades, it does not fail the page")
	assert.False(t, fc.InstallsKnown)
	assert.Equal(t, WhereUnknown, fc.Where.Location.State)

	cloud := finding.Finding{ResourceType: "s3_bucket", ResourceID: "b"}
	calls := inst.calls
	_, err = NewService(fakeFindings{f: cloud}, fakeContext{pack: respond.ContextPack{Finding: cloud}}, fakeReason{}, fakeFactors{}).WithInstalls(inst).Context(context.Background(), "x")
	require.NoError(t, err)
	assert.Equal(t, calls, inst.calls, "no installs read for a finding that is not a package or image")
}

func TestWhere_ResponseCarriesEveryLine(t *testing.T) {
	fc := installed(asset.Locations{Images: images("1")})
	fc.Where = buildWhere(fc)
	resp := ToResponse(fc)
	assert.Equal(t, WhereKindPackage, resp.Where.Kind)
	assert.Equal(t, fc.Where.Location.Text, resp.Where.Location.Text)
	assert.Equal(t, "asset", resp.Where.Location.Links[0].Kind)
	assert.Equal(t, string(WhereNo), resp.Where.Running.State)
}

func TestWhereText(t *testing.T) {
	assert.Equal(t, "team/api", imageRepoName(testAccount+".dkr.ecr.us-east-2.amazonaws.com/team/api"))
	assert.Equal(t, "library/nginx", imageRepoName("library/nginx"))
	assert.True(t, versionLess("1.99.0", "1.100.0"))
	assert.Equal(t, "Go module example.com/m v1.2.3", packageWhat(finding.Finding{ResourceID: "pkg:golang/example.com/m@v1.2.3"}))
	assert.Equal(t, "Debian package openssl 3.0", packageWhat(finding.Finding{ResourceID: "pkg:deb/debian/x@1", Metadata: map[string]string{"ecosystem": "Debian:12", "package": "openssl", "version": "3.0"}}))
	assert.Equal(t, "an S3 bucket", article("S3 bucket"))
	assert.Equal(t, "a Lambda function", article("Lambda function"))
	assert.Equal(t, "an IAM role", article(typeNoun("iam_role")))
	assert.Equal(t, "a, b, c and 2 more", listSome([]string{"a", "b", "c", "d", "e"}))
	assert.Equal(t, "Fix it now.", firstSentence("Fix it now. Then check."))
}
