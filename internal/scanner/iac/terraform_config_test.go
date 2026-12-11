package iac

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// scanOutcome scans files and reports, for one resource and bespoke rule,
// whether it fired, was undecided, or was decided clean.
func scanOutcome(t *testing.T, files map[string]string, resource, rule string) string {
	t.Helper()
	res := Scan(context.Background(), files)
	for _, is := range res.Issues {
		if is.Resource == resource && is.RuleID == rule {
			return "fires"
		}
	}
	for _, k := range res.Undecided {
		if k.Resource == resource && k.RuleID == rule {
			return "undecided"
		}
	}
	for _, r := range Parse(context.Background(), files).Resources {
		if r.ResourceKey() == resource {
			return "clean"
		}
	}
	return "absent"
}

// What the evaluator does not model must never produce a wrong decided value:
// type constraints convert values, override files merge, JSON variable files
// load, and JSON configuration is a gap.
func TestTerraformConfig_NoWrongDecidedValues(t *testing.T) {
	const acl, ip = "iac-tf-s3-public-acl", "iac-tf-instance-public-ip"
	for name, tc := range map[string]struct {
		files                map[string]string
		resource, rule, want string
	}{
		"bool type converts a tfvars string": {map[string]string{
			"main.tf":          `variable "pub" { type = bool }` + "\n" + `resource "aws_instance" "i" { associate_public_ip_address = var.pub == true }`,
			"terraform.tfvars": `pub = "true"`,
		}, "aws_instance.i", ip, "fires"},
		"optional() default applies": {map[string]string{"main.tf": `variable "cfg" {
  type    = object({ acl = optional(string, "public-read") })
  default = {}
}
resource "aws_s3_bucket" "b" { acl = lookup(var.cfg, "acl", "private") }`}, "aws_s3_bucket.b", acl, "fires"},
		"override.tf replaces a local": {map[string]string{
			"main.tf":     `locals { acl = "private" }` + "\n" + `resource "aws_s3_bucket" "b" { acl = local.acl }`,
			"override.tf": `locals { acl = "public-read" }`,
		}, "aws_s3_bucket.b", acl, "fires"},
		"override.tf replaces a variable default": {map[string]string{
			"main.tf":     `variable "acl" { default = "private" }` + "\n" + `resource "aws_s3_bucket" "b" { acl = var.acl }`,
			"override.tf": `variable "acl" { default = "public-read" }`,
		}, "aws_s3_bucket.b", acl, "fires"},
		"_override.tf replaces a resource attribute": {map[string]string{
			"main.tf":       `resource "aws_s3_bucket" "b" { acl = "private" }`,
			"b_override.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`,
		}, "aws_s3_bucket.b", acl, "fires"},
		"terraform.tfvars.json loads": {map[string]string{
			"main.tf":               `variable "acl" { default = "private" }` + "\n" + `resource "aws_s3_bucket" "b" { acl = var.acl }`,
			"terraform.tfvars.json": `{"acl": "public-read"}`,
		}, "aws_s3_bucket.b", acl, "fires"},
		"a fractional count is unknown, not 0": {map[string]string{"main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  count = 0.5\n  acl = \"public-read\"\n}"},
			"aws_s3_bucket.b", acl, "fires"},
		"number type converts a string count": {map[string]string{"main.tf": "variable \"on\" {\n  type = number\n  default = \"0\"\n}\nresource \"aws_s3_bucket\" \"b\" {\n  count = var.on\n  acl = \"public-read\"\n}"},
			"aws_s3_bucket.b", acl, "absent"},
		"set type dedupes": {map[string]string{"main.tf": "variable \"s\" {\n  type = set(string)\n  default = [\"a\", \"a\"]\n}\nresource \"aws_s3_bucket\" \"b\" {\n  count = 2 - length(var.s)\n  acl = \"public-read\"\n}"},
			"aws_s3_bucket.b", acl, "fires"},
		"a typed list equals []": {map[string]string{"main.tf": "variable \"s\" {\n  type = list(string)\n  default = []\n}\nresource \"aws_s3_bucket\" \"b\" {\n  count = var.s == [] ? 0 : 1\n  acl = \"public-read\"\n}"},
			"aws_s3_bucket.b", acl, "fires"},
		"an unreadable type constraint is unknown": {map[string]string{"main.tf": "variable \"acl\" {\n  type = nonsense(string)\n  default = \"private\"\n}\nresource \"aws_s3_bucket\" \"b\" { acl = var.acl }"},
			"aws_s3_bucket.b", acl, "undecided"},
		"null for a non-nullable variable is unknown": {map[string]string{"main.tf": "variable \"acl\" {\n  type = string\n  default = null\n  nullable = false\n}\nresource \"aws_s3_bucket\" \"b\" { acl = var.acl == null ? \"private\" : \"public-read\" }"},
			"aws_s3_bucket.b", acl, "undecided"},
		"\"1\" is not a Terraform bool": {map[string]string{"main.tf": `resource "aws_instance" "i" { associate_public_ip_address = "1" }`},
			"aws_instance.i", ip, "undecided"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.want, scanOutcome(t, tc.files, tc.resource, tc.rule))
		})
	}
	p := Parse(context.Background(), map[string]string{"main.tf.json": `{"resource": {}}`})
	require.Contains(t, p.ParseErrors, "main.tf.json", "JSON configuration is reported unread")
}

// var["x"] and (var).x are charged like var.x: a 4 KiB template reading a
// 250 KiB variable hundreds of times is refused, not built.
func TestEvalCty_VarIndexIsCharged(t *testing.T) {
	big := strings.Repeat("a", 250<<10)
	for _, form := range []string{`var["b"]`, `(var).b`, `var.b`} {
		var e strings.Builder
		e.WriteString(`"`)
		for range 400 {
			e.WriteString("${" + form + "}")
		}
		e.WriteString(`"`)
		start := time.Now()
		r := parsed(t, map[string]string{
			"main.tf":          "variable \"b\" {}\n" + "resource \"aws_s3_bucket\" \"b\" {\n  a = " + e.String() + "\n}\n",
			"terraform.tfvars": "b = \"" + big + "\"\n",
		})["./aws_s3_bucket.b"]
		require.Less(t, time.Since(start), time.Second, form)
		require.True(t, r.Unknown["a"], form)
	}
}

// A number past the exponent bound is unknown wherever it appears, before its
// text is built.
func TestEvalCty_HugeNumbersAreUnknown(t *testing.T) {
	for _, expr := range []string{`"${1e5000000}"`, `upper(1e5000000)`, `jsonencode(1e5000000)`, `true ? 1e5000000 : "x"`, `upper(var.n)`} {
		start := time.Now()
		r := parsed(t, map[string]string{
			"main.tf":          "variable \"n\" {}\nresource \"aws_s3_bucket\" \"b\" {\n  a = " + expr + "\n}\n",
			"terraform.tfvars": "n = 1e1000000\n",
		})["./aws_s3_bucket.b"]
		require.Less(t, time.Since(start), time.Second, expr)
		require.True(t, r.Unknown["a"], expr)
	}
	r := parsed(t, map[string]string{"main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  a = 1e300\n}\n"})["./aws_s3_bucket.b"]
	require.True(t, r.Unknown["a"], "within range but past int64: unknown, not truncated")
	require.Equal(t, fmt.Sprint(int64(5)), fmt.Sprint(parsed(t, map[string]string{"main.tf": "resource \"x\" \"y\" {\n  a = 5\n}\n"})["./x.y"].Attrs["a"].Num))
}

// evalScope is a scope with one variable b of the given size and a small
// budget, for the charging guards.
func evalScope(t *testing.T, size int, budget int64) *scope {
	t.Helper()
	ev := newEvaluator(context.Background(), nil)
	sc := ev.emptyScope()
	big := cty.StringVal(strings.Repeat("a", size))
	sc.vars["b"], sc.varSize["b"] = big, valueSize(big)
	sc.meter.left = budget
	return sc
}

func evalString(t *testing.T, sc *scope, src string) bool {
	t.Helper()
	expr, diags := hclsyntax.ParseExpression([]byte(src), "x.tf", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors())
	_, ok := sc.evalCty(expr)
	return ok
}

// Reading a variable is charged its size however it is written: by name, by
// literal key, or through the whole var object.
func TestEvalCty_VariableReadsAreCharged(t *testing.T) {
	for _, src := range []string{`var.b == ""`, `var["b"] == ""`, `(var).b == ""`} {
		require.False(t, evalString(t, evalScope(t, 200_000, 100_000), src), "%s within a 100k budget", src)
		require.True(t, evalString(t, evalScope(t, 200_000, 10_000_000), src), src)
	}
}

// An expression nests at most maxExprDepth nodes and maxCallDepth calls deep.
func TestEvalCty_DepthCaps(t *testing.T) {
	sc := evalScope(t, 1, maxScanWork)
	parens := func(n int) string { return strings.Repeat("(", n) + "1" + strings.Repeat(")", n) }
	calls := func(n int) string { return strings.Repeat("abs(", n) + "1" + strings.Repeat(")", n) }
	require.True(t, evalString(t, sc, parens(maxExprDepth/2)))
	require.False(t, evalString(t, sc, parens(maxExprDepth)))
	require.True(t, evalString(t, sc, calls(maxCallDepth)))
	require.False(t, evalString(t, sc, calls(maxCallDepth+1)))
}

// A value assembled past maxElements without a large literal or a function —
// a tuple of two large locals — is unknown.
func TestEvalCty_ElementCapOnAssembledValues(t *testing.T) {
	r := parsed(t, map[string]string{"main.tf": "locals {\n  a = " + probeTuple(600, false) + "\n  b = " + probeTuple(600, false) + "\n}\nresource \"x\" \"y\" {\n  both = [local.a, local.b]\n  one = [local.a]\n}\n"})["./x.y"]
	require.True(t, r.Unknown["both"])
	require.False(t, r.Unknown["one"])
}

// Override merging keys nested blocks by the type they produce: an override
// dynamic "X" replaces static and dynamic X, a static X replaces a dynamic
// "X", and other types stay.
func TestMergeOverrides_DynamicBlocks(t *testing.T) {
	sg := func(main, override string) Resource {
		return parsed(t, map[string]string{
			"main.tf":     "resource \"aws_security_group\" \"sg\" {\n" + main + "}\n",
			"override.tf": "resource \"aws_security_group\" \"sg\" {\n" + override + "}\n",
		})["./aws_security_group.sg"]
	}
	dynIngress := "dynamic \"ingress\" {\n for_each = var.r\n content {}\n}\n"
	dynEgress := "dynamic \"egress\" {\n for_each = var.r\n content {}\n}\n"

	p1 := sg("ingress {\n cidr_blocks = [\"0.0.0.0/0\"]\n}\n", dynIngress)
	require.Empty(t, p1.Blocks, "the static world-open block is replaced")
	require.True(t, p1.Dynamic["ingress"])

	p2 := sg(dynIngress+dynEgress, dynIngress)
	require.True(t, p2.Dynamic["ingress"])
	require.True(t, p2.Dynamic["egress"], "another type stays")

	p3 := sg(dynIngress, "ingress {\n cidr_blocks = [\"10.0.0.0/8\"]\n}\n")
	require.False(t, p3.Dynamic["ingress"], "the dynamic block is replaced")
	require.Len(t, p3.Blocks, 1)
}

// An override of a module input is what the called module sees.
func TestMergeOverrides_ModuleInputs(t *testing.T) {
	require.Equal(t, "fires", scanOutcome(t, map[string]string{
		"main.tf":     "module \"m\" {\n source = \"./m\"\n acl = \"private\"\n}\n",
		"override.tf": "module \"m\" {\n acl = \"public-read\"\n}\n",
		"m/main.tf":   "variable \"acl\" {}\nresource \"aws_s3_bucket\" \"b\" { acl = var.acl }\n",
	}, "m/aws_s3_bucket.b", "iac-tf-s3-public-acl"))
}

// Terraform reads a JSON variable file without an evaluation context, so a
// string holding a template sequence is the literal string.
func TestParseJSONVars_TemplateSequencesAreLiteral(t *testing.T) {
	vars, ok := parseJSONVars([]byte(`{"a": "plain", "b": "${var.x}", "c": ["%{if true}x%{endif}"]}`))
	require.True(t, ok)
	require.Equal(t, "plain", vars["a"].AsString())
	require.Equal(t, "${var.x}", vars["b"].AsString())
	require.Equal(t, "%{if true}x%{endif}", vars["c"].Index(cty.NumberIntVal(0)).AsString())
}

// With VariablesUnknown (a module scanned without its caller), a variable's
// default and its variable files are not read: the caller's inputs are not
// known, so what reads a variable is undecided.
func TestScanWith_VariablesUnknown(t *testing.T) {
	files := map[string]string{
		"m/main.tf":          "variable \"acl\" {\n  default = \"public-read\"\n}\nresource \"aws_s3_bucket\" \"b\" { acl = var.acl }\n",
		"m/terraform.tfvars": "acl = \"public-read\"\n",
	}
	require.Equal(t, "fires", scanOutcome(t, files, "m/aws_s3_bucket.b", "iac-tf-s3-public-acl"))
	res := ScanWith(context.Background(), files, ScanOptions{VariablesUnknown: true})
	for _, is := range res.Issues {
		require.NotEqual(t, "iac-tf-s3-public-acl", is.RuleID)
	}
	require.Contains(t, res.Undecided, IssueKey{Resource: "m/aws_s3_bucket.b", RuleID: "iac-tf-s3-public-acl"})
}
