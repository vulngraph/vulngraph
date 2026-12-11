package github

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/internal/scanner/iac/sandbox"
)

const tfScope = "org/app/" + collect.IaCFindingsFamily + "/terraform"

func iacFindingSet(res collect.Result) map[string]bool {
	out := map[string]bool{}
	for _, f := range res.Findings {
		out[f.ID] = true
	}
	return out
}

func scanGap(t *testing.T, res collect.Result) finding.Finding {
	t.Helper()
	for _, f := range res.Findings {
		if f.CheckID == iac.RuleScanIncomplete {
			return f
		}
	}
	require.Fail(t, "no scan-incomplete finding")
	return finding.Finding{}
}

// A failed child is not stored as the tree's derivation: once the worker can
// run one again, the unchanged tree is scanned again.
func TestIaCScanFailureIsNotCachedUnderTheTree(t *testing.T) {
	repo := newDerivationRepo("tree-1")
	repo.files["infra/b.tf"] = "resource \"aws_s3_bucket\" \"b\" { acl = \"public-read\" }\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})
	store := newFakeDerivationStore()
	const acl = "iac:org/app:infra/aws_s3_bucket.b:iac-tf-s3-public-acl"

	sandbox.Configure(sandbox.Plan{})
	t.Cleanup(func() { sandbox.Configure(sandbox.PlanMemory(0, 0, 0)) })
	res := derivationSync(t, estate, store, derivationConfig(t), derivationState())
	_, claimed := completedScopes(res)[tfScope]
	require.False(t, claimed)
	require.False(t, iacFindingSet(res)[acl])

	sandbox.Configure(sandbox.PlanMemory(0, 0, 0))
	res = derivationSync(t, estate, store, derivationConfig(t), derivationState())
	_, claimed = completedScopes(res)[tfScope]
	require.True(t, claimed, "the tree is scanned again, not read from the failed derivation")
	require.True(t, iacFindingSet(res)[acl])
}

// crashingScan runs the real sandboxed scan, but hands the child input that
// crashes it (past the preflight caps) for any set holding target, and
// records the options of every call.
func crashingScan(t *testing.T, target string, opts *[]iac.ScanOptions) {
	t.Helper()
	bomb := "resource \"x\" \"y\" {\n  a = " + strings.Repeat("(", 200000) + "1" + strings.Repeat(")", 200000) + "\n}\n"
	sandboxScan = func(ctx context.Context, files map[string]string, limits sandbox.Limits, o iac.ScanOptions) (iac.Result, error) {
		*opts = append(*opts, o)
		if _, ok := files[target]; ok {
			files = maps.Clone(files)
			files[target] = bomb
		}
		return sandbox.Scan(ctx, files, limits, o)
	}
	t.Cleanup(func() { sandboxScan = sandbox.Scan })
}

// A child that crashes on one module leaves out only that module: the others
// are scanned again together with every variable unknown (their defaults are
// not their callers' inputs), and the result is partial, so nothing closes.
func TestIaCScanChildCrashRetriesTheOtherModules(t *testing.T) {
	var opts []iac.ScanOptions
	crashingScan(t, "main.tf", &opts)
	repo := newDerivationRepo("tree-1")
	repo.files["main.tf"] = "resource \"aws_s3_bucket\" \"root\" {}\n"
	repo.files["a/main.tf"] = "resource \"aws_s3_bucket\" \"b\" { acl = \"public-read\" }\n"
	repo.files["db/main.tf"] = "variable \"public\" {\n  default = true\n}\nresource \"aws_db_instance\" \"db\" {\n  publicly_accessible = var.public\n}\n"
	estate := newDerivationEstate(t, map[string]*derivationRepo{"org/app": repo})

	res := derivationSync(t, estate, newFakeDerivationStore(), derivationConfig(t), derivationState())

	_, claimed := completedScopes(res)[tfScope]
	require.False(t, claimed, "a partial scan closes nothing")
	require.True(t, iacFindingSet(res)["iac:org/app:a/aws_s3_bucket.b:iac-tf-s3-public-acl"], "the modules that scan are kept")
	require.False(t, iacFindingSet(res)["iac:org/app:db/aws_db_instance.db:aws-rds-publicly-accessible"], "a default is not the caller's input")
	require.Contains(t, res.UndecidedFindings, "iac:org/app:db/aws_db_instance.db:aws-rds-publicly-accessible")
	gap := scanGap(t, res)
	require.Contains(t, gap.Description, "the repository root: the scan it stopped")
	require.NotContains(t, gap.Description, "./")
	require.Equal(t, iac.ScanOptions{}, opts[0])
	require.Len(t, opts, 6, "the whole scan, four directories (with infra), then the three good ones together")
	for _, o := range opts[1:] {
		require.True(t, o.VariablesUnknown)
	}
}

// Once the sync's context is done, a failed scan is not retried.
func TestScanTerraformSkipsTheRetryWhenCancelled(t *testing.T) {
	calls := 0
	sandboxScan = func(context.Context, map[string]string, sandbox.Limits, iac.ScanOptions) (iac.Result, error) {
		calls++
		return iac.Result{}, &sandbox.Failure{Reason: "cancelled"}
	}
	t.Cleanup(func() { sandboxScan = sandbox.Scan })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	scan, gaps, failed := scanTerraform(ctx, repo{FullName: "org/app"}, map[string]string{"a/main.tf": "x", "b/main.tf": "y"})

	require.True(t, failed)
	require.True(t, scan.Truncated)
	require.Equal(t, 1, calls)
	require.Equal(t, []string{"the scan cancelled"}, gaps)
}

// A failed Terraform scan withholds the Terraform counts and the totals, not
// the manifests' counts.
func TestIaCPostureMetadataKeepsTheSourcesThatWereMeasured(t *testing.T) {
	coverage := map[string]string{iacCoverageKinds["kubernetes"]: coverageComplete}
	p := iacPosture{Counts: map[string]iacCounts{
		"terraform":  {Failed: true},
		"kubernetes": {Evaluated: 3, Unknown: 1},
	}}
	require.Equal(t, map[string]string{
		"iac_kubernetes_checks_evaluated": "3",
		"iac_kubernetes_checks_unknown":   "1",
	}, iacPostureMetadata(coverage, p))

	p.Counts["terraform"] = iacCounts{Evaluated: 2}
	require.Equal(t, map[string]string{
		"iac_kubernetes_checks_evaluated": "3",
		"iac_kubernetes_checks_unknown":   "1",
		"iac_terraform_checks_evaluated":  "2",
		"iac_terraform_checks_unknown":    "0",
		"iac_checks_evaluated":            "5",
		"iac_checks_unknown":              "1",
	}, iacPostureMetadata(coverage, p))
}
