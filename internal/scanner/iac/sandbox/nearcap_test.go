package sandbox

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/iac"
)

// nearCapRepository is about as much Terraform as the pre-parse cap admits:
// security groups and buckets that read variables, locals and functions.
func nearCapRepository() map[string]string {
	var b strings.Builder
	for i := 0; b.Len() < 3900<<10; i++ {
		fmt.Fprintf(&b, "resource \"aws_security_group\" \"sg%d\" {\n  name = \"${var.name}-sg-%d\"\n  vpc_id = var.vpc_id\n"+
			"  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = \"tcp\"\n    cidr_blocks = var.public ? [\"0.0.0.0/0\"] : [var.cidr]\n  }\n"+
			"  tags = merge(var.tags, { Name = \"sg-%d\", Env = local.env })\n}\n"+
			"resource \"aws_s3_bucket\" \"b%d\" {\n  bucket = \"${local.prefix}-%d\"\n  acl = var.acl\n  tags = var.tags\n}\n", i, i, i, i, i)
	}
	vars := "variable \"name\" { default = \"x\" }\nvariable \"vpc_id\" { default = \"vpc-1\" }\nvariable \"public\" { default = false }\n" +
		"variable \"cidr\" { default = \"10.0.0.0/8\" }\nvariable \"tags\" { default = { a = \"b\" } }\nvariable \"acl\" { default = \"private\" }\n" +
		"locals {\n  env = \"prod\"\n  prefix = \"p\"\n}\n"
	return map[string]string{"main.tf": b.String(), "vars.tf": vars}
}

// On Linux, where RLIMIT_DATA is enforced, a repository at the pre-parse cap
// scans to completion within the plan a default 4Gi worker gets.
func TestScan_NearCapRepositoryFitsTheDefaultPlan(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("RLIMIT_DATA is enforced on Linux only")
	}
	files := nearCapRepository()
	kept, gaps := iac.Preflight(files)
	require.Empty(t, gaps)
	plan := PlanMemory(4<<30, 0, 2560<<20) // the default chart: 4Gi, the ceiling memlimit.WorkerSandboxCeiling gives
	require.Equal(t, 1, plan.Children)
	limits := CurrentLimits()
	limits.Memory = plan.ChildMemory
	res, err := Scan(context.Background(), kept, limits, iac.ScanOptions{})
	require.NoError(t, err)
	require.False(t, res.Truncated)
}
