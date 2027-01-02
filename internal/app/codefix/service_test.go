package codefix

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

func TestPlan_ProtectedRepoOpensThePRReviewGate(t *testing.T) {
	w := newWorld()
	w.setRepoMeta(map[string]string{asset.MetaCodeowners: "/modules/net/ @acme/network\n", asset.MetaCodeownersFile: "present", asset.MetaCodeownerReview: "true"})
	w.knowledge.k = &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{groundRule("never touch prod state"), declaredClaim(note.RelationDeploysFrom, repoName, planPath, note.UseAnswer)}}

	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.False(t, p.Abstain, p.Reason)
	assert.Equal(t, Target{Repo: repoName, Path: planPath, Source: SourceFixLocation}, p.Target)
	assert.Equal(t, GatePRReview, p.Gate.Kind)
	assert.Equal(t, "network", p.Reviewers, "the CODEOWNERS team, normalised as ownership routing does")
	assert.Equal(t, "main", p.DefaultBranch)
	assert.Equal(t, asset.ReviewRequired, p.Review.State)
	require.Len(t, p.GroundRules, 1)
	assert.Equal(t, "never touch prod state", p.GroundRules[0].Text)
	var chosen int
	for _, s := range p.Sources {
		if s.Chosen {
			chosen++
		}
	}
	assert.Equal(t, 2, chosen, "the graph's candidate and the matching declaration are both marked")
}

func TestPlan_UnknownProtectionFailsClosed(t *testing.T) {
	w := newWorld()
	// The repo asset says nothing about reviews: an older sync, or a rule that was never read.
	w.assets.assets[repoName] = asset.Asset{ID: repoName, LastSeen: testNow, Metadata: map[string]string{"default_branch": "main"}}
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.False(t, p.Abstain)
	assert.Equal(t, GateVulngraphApproval, p.Gate.Kind)

	w.assets.assets[repoName] = asset.Asset{ID: repoName, LastSeen: testNow, Metadata: asset.UnknownReview().Metadata()}
	w.assets.assets[repoName].Metadata["default_branch"] = "main"
	p, err = w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	assert.Equal(t, GateVulngraphApproval, p.Gate.Kind)
	assert.Contains(t, p.Gate.Reason, "could not be read")
}

func TestPlan_UnprotectedNeedsVulngraphsApproval(t *testing.T) {
	w := newWorld()
	w.unprotect()
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	assert.Equal(t, GateVulngraphApproval, p.Gate.Kind)
}

func TestPlan_ByAsset(t *testing.T) {
	w := newWorld()
	p, err := w.svc.Plan(context.Background(), Subject{AssetID: sgID})
	require.NoError(t, err)
	require.False(t, p.Abstain)
	assert.Equal(t, sgID, p.AssetID)
	assert.Empty(t, p.FindingID)
}

func TestPlan_Abstains(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(w *world)
		reason string
	}{
		"fix location unreadable": {func(w *world) { w.assets.fix, w.assets.fixErr = asset.FixLocation{}, errBoom }, "could not be read"},
		"fix location not known":  {func(w *world) { w.assets.fix = asset.FixLocation{Known: false} }, "could not be read"},
		"conflict": {func(w *world) {
			w.assets.fix.Conflict, w.assets.fix.ConflictReason = true, "two repos hold equal-strength claims"
			w.assets.fix.LocationConflict, w.assets.fix.LocationConflictReason = true, w.assets.fix.ConflictReason
		}, "conflicts: two repos"},
		"no repo at all":      {func(w *world) { w.assets.fix = asset.FixLocation{Known: true} }, "no repo and file is established"},
		"repo without a path": {func(w *world) { w.assets.fix.Repos[0].Path = "" }, "no repo and file is established"},
		"two strongest repos": {func(w *world) {
			w.assets.fix.Repos = append(w.assets.fix.Repos, asset.FixRepo{Repo: "acme-corp/other", Path: "x.tf", Confidence: "high"})
		}, "equally strong"},
		"declared repo disagrees with the graph": {func(w *world) {
			w.knowledge.k = &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{declaredClaim(note.RelationDeploysFrom, "acme-corp/elsewhere", "a.tf", note.UseAnswer)}}
		}, "report both"},
		"only a lead is declared": {func(w *world) {
			w.assets.fix = asset.FixLocation{Known: true}
			w.knowledge.k = &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{declaredClaim(note.RelationDeploysFrom, repoName, planPath, note.UseLead)}}
		}, "no repo and file is established"},
		"repo not in inventory":  {func(w *world) { delete(w.assets.assets, repoName) }, "not in the GitHub inventory"},
		"asset not in inventory": {func(w *world) { delete(w.assets.assets, sgID) }, "asset is not in inventory"},
		"finding already resolved": {func(w *world) {
			f := w.findings.byID[findingID]
			f.ResolvedAt = testNow
			w.findings.byID[findingID] = f
		}, "already resolved"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld()
			tc.mutate(w)
			p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
			require.NoError(t, err)
			require.True(t, p.Abstain)
			assert.Contains(t, p.Reason, tc.reason)
			assert.Empty(t, p.Target.Repo, "an abstention names no target")
			assert.Empty(t, p.Gate.Kind, "an abstention carries no gate")
		})
	}
}

func TestPlan_AnAttestedDeclarationNamesTheTargetWhenTheGraphDoesNot(t *testing.T) {
	w := newWorld()
	w.assets.fix = asset.FixLocation{Known: true}
	w.knowledge.k = &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{declaredClaim(note.RelationModuleSource, repoName, planPath, note.UseAnswer)}}
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.False(t, p.Abstain, p.Reason)
	assert.Equal(t, SourceDeclared, p.Target.Source)
	require.Len(t, p.Sources, 1)
	assert.Equal(t, note.UseAnswer, p.Sources[0].Use)
}

func TestPlan_ProgressiveContextAndOwnershipWarning(t *testing.T) {
	w := newWorld()
	w.assets.fix.Conflict = true
	w.assets.fix.ConflictReason = "tag and CODEOWNERS name different teams"
	w.assets.fix.Repos[0].Address = "aws_security_group.app"
	w.assets.fix.Repos[0].ModulePath = "module.network"
	w.assets.fix.Repos[0].ModuleSource = "registry/example/network"
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.False(t, p.Abstain, p.Reason)
	assert.Equal(t, w.assets.fix.ConflictReason, p.OwnershipConflict)
	w.assets.fix.Repos[0].Path = ""
	p, err = w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.True(t, p.Abstain)
	assert.Equal(t, []string{"fix_location_path"}, p.MissingContext)
	require.Len(t, p.Sources, 1)
	assert.Equal(t, "aws_security_group.app", p.Sources[0].Address)
	assert.Equal(t, "module.network", p.Sources[0].ModulePath)
	assert.Equal(t, "registry/example/network", p.Sources[0].ModuleSource)
	w.knowledge.k = &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{declaredClaim(note.RelationDeploysFrom, "example/other", "app.tf", note.UseAnswer)}}
	p, err = w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.True(t, p.Abstain)
	assert.Contains(t, p.Reason, "report both")
}

func TestPlanReportsOwnershipAndLocationConflict(t *testing.T) {
	w := newWorld()
	w.assets.fix.Conflict = true
	w.assets.fix.LocationConflict = true
	w.assets.fix.LocationConflictReason = "two repos hold equal-strength claims"
	w.assets.fix.OwnershipConflictReason = "tag and CODEOWNERS name different teams"
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.True(t, p.Abstain)
	assert.Contains(t, p.Reason, w.assets.fix.LocationConflictReason)
	assert.Equal(t, w.assets.fix.OwnershipConflictReason, p.OwnershipConflict)
}

func TestPlan_UnreadDeclarationsAreSaidSo(t *testing.T) {
	w := newWorld()
	w.knowledge.err = errBoom
	p, err := w.svc.Plan(context.Background(), Subject{FindingID: findingID})
	require.NoError(t, err)
	require.False(t, p.Abstain, "the graph's evidence still stands")
	assert.False(t, p.DeclaredKnown, "but the plan says declarations were not read")
}

func TestPlan_Errors(t *testing.T) {
	w := newWorld()
	_, err := w.svc.Plan(context.Background(), Subject{FindingID: "nope"})
	require.ErrorIs(t, err, ErrNotFound)
	_, err = w.svc.Plan(context.Background(), Subject{})
	require.ErrorIs(t, err, ErrInvalid)
}

func TestPlan_RefusesAnAccountLimitedCaller(t *testing.T) {
	w := newWorld()
	scope, _ := estatescope.New([]string{"111122223333"})
	_, err := w.svc.Plan(estatescope.With(context.Background(), scope), Subject{FindingID: findingID})
	require.ErrorIs(t, err, ErrForbidden)
}
