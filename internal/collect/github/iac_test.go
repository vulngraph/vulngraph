package github

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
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

// The IaC findings of a repository are claimed complete only when every
// Terraform file was read and parsed. Anything less — a truncated tree, an
// oversized or unreadable file, a file that does not parse — claims nothing,
// so the sync worker cannot read a finding's absence as a fix. The state read
// is a different question and does not gate the claim.
func TestIaCScanIsClaimedCompleteOnlyWhenEveryFileWasScanned(t *testing.T) {
	const scope = "org/app/" + collect.IaCFindingsFamily
	for name, tc := range map[string]struct {
		edit  func(*derivationRepo)
		state func() *fakeTFStateReader
		want  bool
	}{
		"complete read":          {func(*derivationRepo) {}, derivationState, true},
		"no terraform at all":    {func(r *derivationRepo) { delete(r.files, "infra/main.tf"); delete(r.files, "infra/insecure.tf") }, derivationState, true},
		"state unread":           {func(*derivationRepo) {}, func() *fakeTFStateReader { return nil }, true},
		"tree truncated":         {func(r *derivationRepo) { r.truncated = true }, derivationState, false},
		"tree denied":            {func(r *derivationRepo) { r.treeStatus = http.StatusForbidden }, derivationState, false},
		"terraform file too big": {func(r *derivationRepo) { r.oversized["infra/insecure.tf"] = true }, derivationState, false},
		"terraform file denied":  {func(r *derivationRepo) { r.deniedFiles["infra/insecure.tf"] = true }, derivationState, false},
		"terraform file unparsable": {func(r *derivationRepo) {
			r.files["infra/broken.tf"] = "resource \"aws_s3_bucket\" \"b\" {\n"
		}, derivationState, false},
		"helm template": {func(r *derivationRepo) {
			r.files["chart/templates/deploy.yaml"] = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\n"
		}, derivationState, false},
		"manifest unreadable": {func(r *derivationRepo) {
			r.files["deploy/worker.yaml"] = derivationManifest
			r.deniedFiles["deploy/worker.yaml"] = true
		}, derivationState, false},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newDerivationRepo("tree-1")
			tc.edit(repo)
			estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

			res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), tc.state())

			se, ok := completedScopes(res)[scope]
			require.Equal(t, tc.want, ok)
			if ok {
				require.Equal(t, []string{collect.IaCFindingType}, se.Types)
				n := 0
				for _, f := range res.Findings {
					if f.Source == "iac" && f.ResourceID == "org/app" {
						n++
					}
				}
				require.Equal(t, n, se.Count)
			}
		})
	}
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
