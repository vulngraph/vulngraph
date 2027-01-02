package findingctx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/respond"
)

func imageFinding() finding.Finding {
	return finding.Finding{ID: "f-img", Source: "image_vuln", ResourceType: "container_image", ResourceID: "image/a", ResourceName: "team/api:1"}
}

// baseImageFinding is a per-base root-cause finding over 20 running images,
// whose resource is one representative image.
func baseImageFinding(exposed string) finding.Finding {
	f := imageFinding()
	f.Source = baseImageSource
	f.Title = "Base debian:13: 20 running images, 361 base-layer CVEs (0 KEV)"
	f.Metadata = map[string]string{"running_images": "20", "workloads": "5", "exposed_workloads": exposed}
	return f
}

// runningImage is the image itself, run by the workloads named.
func runningImage(workloads ...string) asset.Locations {
	im := asset.InstalledImage{ID: "image/a", RunningKnown: true, RunningCount: len(workloads)}
	for _, w := range workloads {
		im.Running = append(im.Running, asset.RunningWorkload{ID: w, Type: "ecs_service", Name: w})
	}
	return asset.Locations{AssetID: "image/a", Images: []asset.InstalledImage{im}}
}

func imageContext(f finding.Finding, loc asset.Locations, exposure map[string]asset.ExposureAssessment) FindingContext {
	return FindingContext{
		ContextPack: respond.ContextPack{Finding: f, Exposure: respond.ExposureFlags{PeersKnown: true}},
		Installs:    &loc, InstallsKnown: true,
		RunnerExposure: exposure, RunnerExposureKnown: exposure != nil,
	}
}

func TestWhereBaseImageUnmeasuredReachIsUnknown(t *testing.T) {
	f := imageFinding()
	f.Source = baseImageSource
	f.Metadata = map[string]string{}
	w := buildWhere(imageContext(f, runningImage("wl-a"), tiers(asset.PublicAccessNone, "wl-a")), false)
	require.Equal(t, WhereUnknown, w.Exposure.State, w.Exposure.Text)
}

func TestWhereBaseImagePreservesConfirmedRunnerLinks(t *testing.T) {
	f := baseImageFinding("1")
	f.Metadata[asset.MetaWorkloadExposed] = "true"
	fc := imageContext(f, runningImage("wl-a"), tiers(asset.PublicAccessConfirmed, "wl-a"))
	fc.Factors = []enrich.Factor{{Source: "internet_reach", Points: 14}}
	got := imageExposureAnswer(fc)
	require.Equal(t, WhereYes, got.State)
	require.Equal(t, []WhereLink{assetLink("wl-a", "wl-a")}, got.Links)
}

func TestWhereBaseImageModeledReachOverridesNone(t *testing.T) {
	f := imageFinding()
	f.Source = baseImageSource
	f.Metadata = map[string]string{asset.MetaWorkloadExposed: "false"}
	fc := imageContext(f, runningImage("wl-a"), tiers(asset.PublicAccessNone, "wl-a"))
	fc.Factors = []enrich.Factor{{Source: "internet_reach", Points: 14}}
	require.Equal(t, WhereYes, buildWhere(fc, false).Exposure.State)
	fc.Factors = nil
	fc.Exposure.EdgeKnown = true
	fc.Exposure.EdgeTier = respond.ExposureModeledPath
	require.Equal(t, WhereYes, buildWhere(fc, false).Exposure.State)
	fc.Exposure.EdgeKnown = false
	require.Equal(t, WhereUnknown, buildWhere(fc, false).Exposure.State, "legacy direct-only negative is not a reach measurement")
	fc.Finding.Metadata[asset.MetaWorkloadReachMeasured] = "true"
	require.Equal(t, WhereNo, buildWhere(fc, false).Exposure.State)
}

func tiers(tier string, ids ...string) map[string]asset.ExposureAssessment {
	out := map[string]asset.ExposureAssessment{}
	for _, id := range ids {
		out[id] = asset.ExposureAssessment{Tier: tier}
	}
	return out
}

// No lineage is read for an image finding, so no line may say one failed; the
// exposure comes from the workloads the running line lists.
func TestWhere_ImageExposureIsItsWorkloads(t *testing.T) {
	cases := []struct {
		name     string
		fc       FindingContext
		state    WhereState
		contains string
	}{
		{"a confirmed runner", imageContext(imageFinding(), runningImage("wl-a", "wl-b"),
			map[string]asset.ExposureAssessment{"wl-a": {Tier: asset.PublicAccessNone}, "wl-b": {Tier: asset.PublicAccessConfirmed}}),
			WhereYes, "a workload running it is internet-exposed (confirmed)"},
		{"a possible runner", imageContext(imageFinding(), runningImage("wl-a"), tiers(asset.PublicAccessPossible, "wl-a")),
			WherePossible, "no path is confirmed"},
		{"every runner graded none", imageContext(imageFinding(), runningImage("wl-a", "wl-b"), tiers(asset.PublicAccessNone, "wl-a", "wl-b")),
			WhereUnknown, "a modeled internet path to the workloads has not been ruled out"},
		{"a runner not swept", imageContext(imageFinding(), runningImage("wl-a"),
			map[string]asset.ExposureAssessment{"wl-a": {Tier: asset.ExposureTierUnknown, Why: asset.ExposureUnknownNoSweep}}),
			WhereUnknown, "no recent correlation sweep has evaluated it"},
		{"the runner exposure read failed", imageContext(imageFinding(), runningImage("wl-a"), nil),
			WhereUnknown, "could not be read"},
		{"no runner", imageContext(imageFinding(), runningImage(), map[string]asset.ExposureAssessment{}),
			WhereUnknown, "no workload is known to run it"},
		{"group with confirmed direct exposure", imageContext(baseImageFinding("2"), runningImage("wl-a"), tiers(asset.PublicAccessNone, "wl-a")),
			WhereYes, "at least 2 of the 5 workloads running an image on this base have a direct or modeled internet path"},
		{"group none direct, own runner possible", imageContext(baseImageFinding("0"), runningImage("wl-a"), tiers(asset.PublicAccessPossible, "wl-a")),
			WherePossible, "no path is confirmed"},
		{"group none direct is not none", imageContext(baseImageFinding("0"), runningImage("wl-a"), tiers(asset.PublicAccessNone, "wl-a")),
			WhereUnknown, "graded only for this image's own workloads"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := buildWhere(tc.fc, false)
			assert.Equal(t, tc.state, w.Exposure.State, w.Exposure.Text)
			assert.Contains(t, w.Exposure.Text, tc.contains)
			assert.NotContains(t, w.Exposure.Text, "lineage", "no lineage is read for an image finding")
			assert.NotContains(t, w.Running.Text, "lineage")
		})
	}
}

// An account-limited caller's installs are read within its accounts, so a
// workload in another account may run the image or be exposed: neither line
// may say no to it, while a yes it can see stands.
func TestWhere_ImageScopedCallerNeverReadsNo(t *testing.T) {
	none := buildWhere(imageContext(imageFinding(), runningImage("wl-a"), tiers(asset.PublicAccessNone, "wl-a")), true)
	assert.Equal(t, WhereUnknown, none.Exposure.State, none.Exposure.Text)
	assert.Contains(t, none.Exposure.Text, lineageWithheld)
	assert.Equal(t, WhereYes, none.Running.State, "a runner it can see is a yes")

	idle := buildWhere(imageContext(imageFinding(), runningImage(), map[string]asset.ExposureAssessment{}), true)
	assert.Equal(t, WhereUnknown, idle.Running.State, idle.Running.Text)
	assert.Contains(t, idle.Running.Text, lineageWithheld)

	exposed := buildWhere(imageContext(imageFinding(), runningImage("wl-a"), tiers(asset.PublicAccessConfirmed, "wl-a")), true)
	assert.Equal(t, WhereYes, exposed.Exposure.State)

	unscoped := buildWhere(imageContext(imageFinding(), runningImage(), map[string]asset.ExposureAssessment{}), false)
	assert.Equal(t, WhereNo, unscoped.Running.State, "the estate-wide read is a measured no")
}

// A truncated workload list never grades the image unexposed.
func TestWhere_ImageTruncatedRunnersAreNotNone(t *testing.T) {
	loc := runningImage("wl-a")
	loc.Images[0].RunningCount = 12
	w := buildWhere(imageContext(imageFinding(), loc, tiers(asset.PublicAccessNone, "wl-a")), false)
	assert.Equal(t, WhereUnknown, w.Exposure.State)
	assert.Contains(t, w.Exposure.Text, "not every workload running it was read")
}

// The running line counts what the title counts: the base's running images,
// not the representative image's.
func TestWhere_BaseImageRunningAgreesWithTitle(t *testing.T) {
	w := buildWhere(imageContext(baseImageFinding("0"), runningImage("wl-a", "wl-b"), tiers(asset.PublicAccessNone, "wl-a", "wl-b")), false)
	assert.Equal(t, WhereYes, w.Running.State)
	assert.Equal(t, "yes: 20 running images are built on this base, in 5 workloads (2 listed)", w.Running.Text)
	require.Len(t, w.Running.Links, 2)

	single := buildWhere(imageContext(imageFinding(), runningImage("wl-a", "wl-b"), nil), false)
	assert.Equal(t, "yes: it runs in 2 workloads", single.Running.Text)
}

// The running line links at most maxWhereLinks workloads, and a base-image
// finding links only the representative image's: the text says how many of
// the counted workloads are listed whenever it links fewer.
func TestWhere_ImageRunningSaysHowManyAreListed(t *testing.T) {
	baseOf := func(workloads string) finding.Finding {
		f := baseImageFinding("0")
		f.Metadata["workloads"] = workloads
		return f
	}
	cases := []struct {
		name  string
		f     finding.Finding
		loc   asset.Locations
		text  string
		links int
	}{
		{"base, some listed", baseOf("9"), runningImage("wl-a", "wl-b"),
			"yes: 20 running images are built on this base, in 9 workloads (2 listed)", 2},
		{"base, all listed", baseOf("2"), runningImage("wl-a", "wl-b"),
			"yes: 20 running images are built on this base, in 2 workloads", 2},
		{"base, none listed", baseOf("9"), runningImage(),
			"yes: 20 running images are built on this base, in 9 workloads (none listed)", 0},
		{"base, more than the link cap", baseOf("9"), runningImage("wl-a", "wl-b", "wl-c", "wl-d"),
			"yes: 20 running images are built on this base, in 9 workloads (3 listed)", 3},
		{"image, all listed", imageFinding(), runningImage("wl-a", "wl-b"),
			"yes: it runs in 2 workloads", 2},
		{"image, more than the link cap", imageFinding(), runningImage("wl-a", "wl-b", "wl-c", "wl-d"),
			"yes: it runs in 4 workloads (3 listed)", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := buildWhere(imageContext(tc.f, tc.loc, nil), false)
			assert.Equal(t, WhereYes, w.Running.State)
			assert.Equal(t, tc.text, w.Running.Text)
			assert.Len(t, w.Running.Links, tc.links)
		})
	}
}

func TestContext_ImageReadsItsRunnersExposure(t *testing.T) {
	f := imageFinding()
	inst := &fakeInstalls{loc: runningImage("wl-a"), exposure: tiers(asset.PublicAccessConfirmed, "wl-a")}
	s := NewService(fakeFindings{f: f}, fakeContext{pack: respond.ContextPack{Finding: f}}, fakeReason{}, fakeFactors{}).WithInstalls(inst)
	fc, err := s.Context(context.Background(), f.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"wl-a"}, inst.exposureIDs)
	assert.True(t, fc.RunnerExposureKnown)
	assert.Equal(t, WhereYes, fc.Where.Exposure.State)

	inst.exposureErr = errors.New("boom")
	fc, err = s.Context(context.Background(), f.ID)
	require.NoError(t, err)
	assert.False(t, fc.RunnerExposureKnown, "a failed read is unknown, not unexposed")
	assert.Equal(t, WhereUnknown, fc.Where.Exposure.State)
}

// The listed count names workloads only: a link of another kind on the same
// line is not a listed workload.
func TestWorkloadLinkCountCountsOnlyWorkloads(t *testing.T) {
	links := []WhereLink{assetLink("api", "w-1"), {Label: "the finding", Kind: WhereLinkFinding, ID: "f-1"}, assetLink("web", "w-2")}
	assert.Equal(t, 2, workloadLinkCount(links))
	assert.Equal(t, " (2 listed)", listedNote(9, workloadLinkCount(links)))
	assert.Zero(t, workloadLinkCount(nil))
}

func TestSupplyChainImageUsesImageLines(t *testing.T) {
	f := imageFinding()
	f.Source = "supply_chain"
	fc := imageContext(f, runningImage("workload"), tiers(asset.PublicAccessConfirmed, "workload"))
	require.Nil(t, fc.SupplyChain)
	w := buildWhere(fc, false)
	require.Equal(t, WhereKindImage, w.Kind)
	require.Equal(t, imageRunningLine(fc, false), w.Running)
	require.Equal(t, imageExposureLine(fc, false), w.Exposure)
	require.NotContains(t, buildNarrative(fc.ContextPack), "repository deployment lineage")
}

func TestImageOriginWithoutOwner(t *testing.T) {
	loc := runningImage()
	loc.Images[0].OwnerReason = "the source was not observed"
	withReason := imageContext(imageFinding(), loc, nil)
	withoutReason := imageContext(imageFinding(), runningImage(), nil)
	unread := withoutReason
	unread.InstallsKnown = false
	for _, tc := range []struct {
		name string
		fc   FindingContext
		want string
	}{
		{"reason", withReason, "the source was not observed"},
		{"no reason", withoutReason, "no repository is linked to this container image"},
		{"unread", unread, "the container image's source repository could not be read"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := originLine(tc.fc, WhereKindImage, false)
			require.Equal(t, WhereUnknown, got.State)
			require.Contains(t, got.Text, tc.want)
		})
	}
	got := originLine(withoutReason, WhereKindPackage, false)
	require.Contains(t, got.Text, "the repositories that depend on it could not be read")
}

func TestImageOriginScopedWithholdsEstateReason(t *testing.T) {
	loc := runningImage()
	loc.Images[0].OwnerReason = "estate-wide reason"
	fc := imageContext(imageFinding(), loc, nil)
	for _, known := range []bool{true, false} {
		fc.InstallsKnown = known
		got := originLine(fc, WhereKindImage, true)
		require.Equal(t, WhereUnknown, got.State)
		require.Contains(t, got.Text, lineageWithheld)
		require.NotContains(t, got.Text, "estate-wide reason")
	}
}
