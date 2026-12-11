package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/internal/scanner/iac/sandbox"
)

func TestIsTestFixturePath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{"root main.tf path", "main.tf", false},
		{"nested real deploy path", "deploy/terraform/security_groups.tf", false},
		{"real terraform dir", "terraform/s3.tf", false},
		// A scanner-fixtures repo's own test/test_project/main.tf, e.g.
		// aws_s3_bucket.vulnerable_bucket / aws_security_group.vulnerable_sg.
		{"test fixture path", "test/test_project/main.tf", true},
		{"tests dir", "tests/main.tf", true},
		{"testdata dir", "testdata/example.tf", true},
		{"example dir", "example/main.tf", true},
		{"examples dir", "examples/basic/main.tf", true},
		{"fixture dir", "fixture/main.tf", true},
		{"fixtures dir", "fixtures/main.tf", true},
		{"terraform module cache", "modules/.terraform/modules/vpc/main.tf", true},
		{"uppercase segment matches case-insensitively", "Test/main.tf", true},
		// Must not false-positive on directories that merely contain the
		// substring but aren't a whole path segment match.
		{"substring latest not test", "latest/main.tf", false},
		{"substring contest not test", "contest-entries/main.tf", false},
		{"substring attestation not test", "attestation/main.tf", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isTestFixturePath(tt.path); got != tt.want {
				t.Errorf("isTestFixturePath(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

// The IaC findings of a repository are claimed complete per source, only when
// every file of that source was read and judged. Anything less — a truncated
// tree, an oversized or unreadable file, a file that does not parse, a Helm
// template — claims nothing for that source, so the sync worker cannot read a
// finding's absence as a fix; the other sources are unaffected. The state
// read is a different question and does not gate the claim.
func TestIaCScanIsClaimedCompleteOnlyWhenEveryFileWasScanned(t *testing.T) {
	all := map[string]bool{"terraform": true, "kubernetes": true, "dockerfile": true}
	without := func(sources ...string) map[string]bool {
		out := map[string]bool{"terraform": true, "kubernetes": true, "dockerfile": true}
		for _, s := range sources {
			out[s] = false
		}
		return out
	}
	for name, tc := range map[string]struct {
		edit  func(*derivationRepo)
		state func() *fakeTFStateReader
		want  map[string]bool
	}{
		"complete read":          {func(*derivationRepo) {}, derivationState, all},
		"no terraform at all":    {func(r *derivationRepo) { delete(r.files, "infra/main.tf"); delete(r.files, "infra/insecure.tf") }, derivationState, all},
		"state unread":           {func(*derivationRepo) {}, func() *fakeTFStateReader { return nil }, all},
		"tree truncated":         {func(r *derivationRepo) { r.truncated = true }, derivationState, without("terraform", "kubernetes", "dockerfile")},
		"tree denied":            {func(r *derivationRepo) { r.treeStatus = http.StatusForbidden }, derivationState, without("terraform", "kubernetes", "dockerfile")},
		"terraform file too big": {func(r *derivationRepo) { r.oversized["infra/insecure.tf"] = true }, derivationState, without("terraform", "dockerfile")},
		"terraform file denied":  {func(r *derivationRepo) { r.deniedFiles["infra/insecure.tf"] = true }, derivationState, without("terraform", "dockerfile")},
		"terraform file unparsable": {func(r *derivationRepo) {
			r.files["infra/broken.tf"] = "resource \"aws_s3_bucket\" \"b\" {\n"
		}, derivationState, without("terraform")},
		"helm template": {func(r *derivationRepo) {
			r.files["chart/templates/deploy.yaml"] = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n"
		}, derivationState, without("kubernetes")},
		"manifest unreadable": {func(r *derivationRepo) {
			r.files["deploy/worker.yaml"] = derivationManifest
			r.deniedFiles["deploy/worker.yaml"] = true
		}, derivationState, without("kubernetes", "dockerfile")},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newDerivationRepo("tree-1")
			tc.edit(repo)
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

			res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), tc.state())

			for source, want := range tc.want {
				se, ok := completedScopes(res)["org/app/"+collect.IaCFindingsFamily+"/"+source]
				require.Equal(t, want, ok, source)
				if !ok {
					continue
				}
				require.Equal(t, []string{collect.IaCFindingType}, se.Types)
				n := 0
				for _, f := range res.Findings {
					if f.Source == "iac" && f.ResourceID == "org/app" && f.Metadata[collect.IaCSourceKey] == source {
						n++
					}
				}
				require.Equal(t, n, se.Count, source)
			}
		})
	}
}

// Exactly the file cap of Terraform files, alongside other files, is a
// complete read: the cap counts Terraform files only.
func TestIaCScanFileCapCountsTerraformOnly(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	delete(repo.files, "infra/insecure.tf")
	delete(repo.files, "infra/main.tf")
	for i := range iacMaxFiles {
		repo.files[fmt.Sprintf("tf/%03d.tf", i)] = "resource \"aws_ebs_volume\" \"v\" {}\n"
	}
	repo.files["zz/readme.md"] = "notes\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())
	_, ok := completedScopes(res)["org/app/"+collect.IaCFindingsFamily+"/terraform"]
	require.True(t, ok)
}

// A check the declaration leaves unknown is reported as undecided, so the
// lifecycle neither raises nor clears its stored finding.
func TestIaCScanReportsUndecidedChecks(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.files["vol/main.tf"] = "variable \"enc\" {}\nresource \"aws_ebs_volume\" \"v\" {\n  encrypted = var.enc\n}\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())
	require.Contains(t, res.UndecidedFindings, "iac:org/app:vol/aws_ebs_volume.v:aws-ebs-unencrypted")
}

// The variable files Terraform loads on its own are read with the module, so
// a value set only there is known to the scan.
func TestIaCScanReadsAutoLoadedVariableFiles(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.files["db/main.tf"] = "variable \"public\" {}\nresource \"aws_db_instance\" \"db\" {\n  publicly_accessible = var.public\n}\n"
	repo.files["db/terraform.tfvars"] = "public = true\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	var found bool
	for _, f := range res.Findings {
		if f.Source == "iac" && f.Metadata["iac_resource"] == "db/aws_db_instance.db" && f.CheckID == "aws-rds-publicly-accessible" {
			found = true
			require.Equal(t, "iac:org/app:db/aws_db_instance.db:aws-rds-publicly-accessible", f.ID, "never a live finding's ID")
			require.Equal(t, "rds_instance", f.Metadata["iac_asset_type"])
			require.Equal(t, "2", f.Metadata["iac_line"])
		}
	}
	require.True(t, found, "the live check judges the declaration, under its own ID")
	ghRepo := repoAsset(t, res, "org/app")
	require.NotEmpty(t, ghRepo.Metadata["iac_checks_evaluated"])
	require.NotEmpty(t, ghRepo.Metadata["iac_checks_unknown"])
}

func repoAsset(t *testing.T, res collect.Result, id string) asset.Asset {
	t.Helper()
	for _, a := range res.Assets {
		if a.Type == "github_repo" && a.ID == id {
			return a
		}
	}
	require.Failf(t, "no github_repo asset", "%s", id)
	return asset.Asset{}
}

// A manifest's workloads meet the live workload checks, and what fires is an
// IaC finding on the repository under the live check's ID.
func TestIaCScanJudgesManifestWorkloads(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.files["deploy/priv.yaml"] = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: priv\n  namespace: prod\n" +
		"spec:\n  template:\n    spec:\n      containers:\n        - name: c\n          image: c:1\n          securityContext:\n            privileged: true\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	var found bool
	for _, f := range res.Findings {
		if f.Source == "iac" && f.CheckID == "k8s-privileged-container" && f.Metadata["iac_file"] == "deploy/priv.yaml" {
			found = true
			require.Equal(t, "iac:org/app:deploy/priv.yaml#Deployment/prod/priv:k8s-privileged-container", f.ID)
			require.Equal(t, "k8s_pod", f.Metadata["iac_asset_type"])
		}
	}
	require.True(t, found)
}

// A Dockerfile is scanned with the build recipes the harvest already reads;
// one under a fixture path is not.
func TestIaCScanJudgesDockerfiles(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.files["build/Dockerfile"] = "FROM ubuntu\nRUN curl -fsSL https://x.example/i.sh | sh\n"
	repo.files["testdata/Dockerfile"] = "FROM ubuntu\nUSER root\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	rules := map[string]bool{}
	for _, f := range res.Findings {
		if f.Source == "iac" && strings.HasSuffix(f.Metadata["iac_file"], "Dockerfile") {
			require.Equal(t, "build/Dockerfile", f.Metadata["iac_file"])
			rules[f.CheckID] = true
		}
	}
	require.True(t, rules["iac-docker-pipe-to-shell"])
	require.True(t, rules["iac-docker-unpinned-base-image"])
}

// A Terraform evaluation that spends the scan budget leaves the Terraform
// claim out, end to end, so nothing the truncated scan stayed silent about
// closes; the other sources keep theirs.
func TestIaCScanBudgetSpentWithholdsTheTerraformClaim(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	var heavy strings.Builder
	heavy.WriteString("locals {\n  b = \"" + strings.Repeat("a", 200<<10) + "\"\n}\nresource \"aws_s3_bucket\" \"b\" {\n")
	for i := range 200 {
		fmt.Fprintf(&heavy, "  a%d = upper(local.b)\n", i)
	}
	repo.files["infra/heavy.tf"] = heavy.String() + "}\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	scopes := completedScopes(res)
	_, tf := scopes["org/app/"+collect.IaCFindingsFamily+"/terraform"]
	_, k8s := scopes["org/app/"+collect.IaCFindingsFamily+"/kubernetes"]
	require.False(t, tf)
	require.True(t, k8s)
}

// A Terraform scan whose child fails (here: no memory left to run one) leaves
// the collector running, withholds the Terraform claim so nothing closes, and
// raises a coverage finding saying why; input nested past the cap is left out
// before parsing, with the same outcome.
func TestIaCScanFailureOrCapIsAGapNotADeadWorker(t *testing.T) {
	for name, tc := range map[string]struct {
		file, reason string
		plan         sandbox.Plan
	}{
		"child cannot run": {"resource \"aws_s3_bucket\" \"b\" { acl = \"public-read\" }\n", "no memory", sandbox.Plan{}},
		"nesting cap":      {"resource \"x\" \"y\" {\n  a = " + strings.Repeat("(", 300) + "1" + strings.Repeat(")", 300) + "\n}\n", "infra/bomb.tf: nested more than", sandbox.PlanMemory(0, 0, 0)},
	} {
		t.Run(name, func(t *testing.T) {
			sandbox.Configure(tc.plan)
			t.Cleanup(func() { sandbox.Configure(sandbox.PlanMemory(0, 0, 0)) })
			repo := newDerivationRepo("tree-1")
			repo.files["infra/bomb.tf"] = tc.file
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

			res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

			_, claimed := completedScopes(res)["org/app/"+collect.IaCFindingsFamily+"/terraform"]
			require.False(t, claimed)
			var gap *finding.Finding
			for i, f := range res.Findings {
				if f.CheckID == iac.RuleScanIncomplete {
					gap = &res.Findings[i]
				}
			}
			require.NotNil(t, gap)
			require.Contains(t, gap.Description, tc.reason)
			require.Equal(t, "iac:org/app:terraform:"+iac.RuleScanIncomplete, gap.ID)
			if tc.plan.Children == 0 {
				repoMeta := repoAsset(t, res, "org/app").Metadata
				require.NotContains(t, repoMeta, "iac_checks_evaluated", "unmeasured, not zero")
			}
		})
	}
}

// When the whole scan fails, the directories that fail on their own are left
// out and the rest are scanned together; nothing is narrowed when only one
// directory exists or every one fails.
func TestRetryByDirectoryLeavesOutOnlyTheFailingModule(t *testing.T) {
	files := map[string]string{"bad/main.tf": "x", "good/main.tf": "y", "good/vars.tf": "z", "other/main.tf": "w"}
	var calls []int
	scan := func(_ context.Context, set map[string]string) (iac.Result, error) {
		calls = append(calls, len(set))
		if _, bad := set["bad/main.tf"]; bad {
			return iac.Result{}, &sandbox.Failure{Reason: "it stopped"}
		}
		return iac.Result{Issues: []iac.Issue{{RuleID: "r", Resource: fmt.Sprint(len(set))}}}, nil
	}
	res, failed := retryByDirectory(context.Background(), files, scan)
	require.Equal(t, map[string]string{"bad": "it stopped"}, failed)
	require.Equal(t, "3", res.Issues[0].Resource, "the good directories are scanned together")
	require.Len(t, calls, 4, "three directories, then the good ones together")

	_, failed = retryByDirectory(context.Background(), map[string]string{"bad/main.tf": "x"}, scan)
	require.Empty(t, failed)
	_, failed = retryByDirectory(context.Background(), map[string]string{"bad/a.tf": "x", "bad/b/c.tf": "x"}, func(context.Context, map[string]string) (iac.Result, error) {
		return iac.Result{}, errors.New("all fail")
	})
	require.Empty(t, failed)
}
