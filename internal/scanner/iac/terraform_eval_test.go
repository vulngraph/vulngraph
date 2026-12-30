package iac

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

// parsed parses files and returns the resources by address within module dir.
func parsed(t *testing.T, files map[string]string) map[string]Resource {
	t.Helper()
	parsedRes := Parse(context.Background(), files)
	rs, errs := parsedRes.Resources, parsedRes.ParseErrors
	require.Nil(t, errs)
	out := map[string]Resource{}
	for _, r := range rs {
		out[r.Module+"/"+r.Address] = r
	}
	return out
}

func TestParse_VariablesDefaultsAndVariableFiles(t *testing.T) {
	main := `
variable "public" { default = false }
variable "encrypted" { default = true }
variable "class" {}
variable "from_file" { default = "default" }
variable "from_auto" { default = "default" }
variable "from_env_file" { default = "default" }
resource "aws_db_instance" "db" {
  publicly_accessible = var.public
  storage_encrypted   = var.encrypted
  instance_class      = var.class
  a = var.from_file
  b = var.from_auto
  c = var.from_env_file
}
`
	rs := parsed(t, map[string]string{
		"infra/main.tf":              main,
		"infra/terraform.tfvars":     "public = true\nfrom_file = \"tfvars\"\nfrom_auto = \"tfvars\"\n",
		"infra/z.auto.tfvars":        "from_auto = \"auto\"\n",
		"infra/prod.tfvars":          "from_env_file = \"prod\"\n",
		"elsewhere/terraform.tfvars": "public = false\n",
	})
	db := rs["infra/aws_db_instance.db"]
	require.Equal(t, Value{Kind: "bool", Bool: true}, db.Attrs["publicly_accessible"], "terraform.tfvars overrides the default")
	require.Equal(t, Value{Kind: "bool", Bool: true}, db.Attrs["storage_encrypted"], "the default applies when no file sets it")
	require.True(t, db.Unknown["instance_class"], "a variable with no value is unknown, not unset")
	require.NotContains(t, db.Attrs, "instance_class")
	require.Equal(t, "tfvars", db.Attrs["a"].Str)
	require.Equal(t, "auto", db.Attrs["b"].Str, "*.auto.tfvars loads after terraform.tfvars")
	require.Equal(t, "default", db.Attrs["c"].Str, "a -var-file is a per-run choice, not read")
}

func TestParse_LocalsAndFunctions(t *testing.T) {
	tf := `
variable "env" { default = "prod" }
locals {
  name   = "${var.env}-data"
  tags   = merge({ team = "core" }, { env = var.env })
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  upper  = upper(local.name)
  a      = local.b
  b      = local.a
  bucket = aws_s3_bucket.other.id
  fmt    = format("%s", "x")
}
resource "aws_s3_bucket" "b" {
  bucket = local.upper
  tags   = local.tags
  cyclic = local.a
  ref    = local.bucket
  fmt    = local.fmt
  other  = aws_s3_bucket.other.id
  null_v = null
}
resource "aws_iam_policy" "admin" { policy = local.policy }
`
	rs := parsed(t, map[string]string{"main.tf": tf})
	b := rs["./aws_s3_bucket.b"]
	require.Equal(t, "PROD-DATA", b.Attrs["bucket"].Str)
	require.Equal(t, map[string]Value{"team": {Kind: "string", Str: "core"}, "env": {Kind: "string", Str: "prod"}}, b.Attrs["tags"].Map, "maps are kept")
	for _, attr := range []string{"cyclic", "ref", "fmt", "other"} {
		require.True(t, b.Unknown[attr], attr)
		require.NotContains(t, b.Attrs, attr, attr)
	}
	require.Equal(t, "aws_s3_bucket.other", b.Refs["other"])
	require.NotContains(t, b.Attrs, "null_v")
	require.False(t, b.Unknown["null_v"], "an explicit null leaves the provider default")

	issues := Scan(context.Background(), map[string]string{"main.tf": tf}).Issues
	require.Contains(t, ruleIDs(issues), "aws-iam-policy-full-admin", "a jsonencode policy is readable")
}

func TestParse_ModuleInputs(t *testing.T) {
	module := `
variable "public" { default = false }
variable "size" { default = 10 }
resource "aws_db_instance" "db" {
  publicly_accessible = var.public
  allocated_storage   = var.size
}
`
	one := parsed(t, map[string]string{
		"main.tf": `module "db" {
  source = "./modules/db"
  public = true
}`,
		"modules/db/main.tf":          module,
		"modules/db/terraform.tfvars": "public = false\n",
	})
	db := one["modules/db/aws_db_instance.db"]
	require.Equal(t, Value{Kind: "bool", Bool: true}, db.Attrs["publicly_accessible"], "the caller's value wins; a called module's tfvars are not loaded")
	require.Equal(t, int64(10), db.Attrs["allocated_storage"].Num, "the default applies when no caller passes it")

	two := parsed(t, map[string]string{
		"a/main.tf": `module "db" {
  source = "../modules/db"
  public = true
}`,
		"b/main.tf": `module "db" {
  source = "../modules/db"
  public = false
}`,
		"modules/db/main.tf": module,
	})
	require.True(t, two["modules/db/aws_db_instance.db"].Unknown["publicly_accessible"], "callers that disagree leave it unknown")

	cycle := parsed(t, map[string]string{
		"a/main.tf": `variable "x" { default = 1 }` + "\n" + `module "b" {
  source = "../b"
  x = var.x
}` + "\n" + `resource "r" "a" { v = var.x }`,
		"b/main.tf": `variable "x" { default = 2 }` + "\n" + `module "a" {
  source = "../a"
  x = var.x
}` + "\n" + `resource "r" "b" { v = var.x }`,
	})
	require.Len(t, cycle, 2, "a module cycle terminates")
}

func TestParse_CountZeroAndDynamicBlocks(t *testing.T) {
	tf := `
variable "enabled" { default = false }
resource "aws_instance" "off" {
  count = var.enabled ? 1 : 0
  associate_public_ip_address = true
}
resource "aws_security_group" "sg" {
  dynamic "ingress" {
    for_each = var.rules
    content { cidr_blocks = ["0.0.0.0/0"] }
  }
  egress { cidr_blocks = ["10.0.0.0/8"] }
}
`
	rs := parsed(t, map[string]string{"main.tf": tf})
	require.NotContains(t, rs, "./aws_instance.off", "count = 0 declares nothing")
	sg := rs["./aws_security_group.sg"]
	require.True(t, sg.Dynamic["ingress"])
	require.Len(t, sg.Blocks, 1)
	require.Equal(t, "egress", sg.Blocks[0].Type)
	require.Greater(t, sg.Line, 0)
}

// A chain of locals that each double the last would reach 2^64 bytes. Every
// value is bounded, so the chain stops at the bound and what reads past it is
// unknown, within bounded time.
func TestParse_DoublingLocalsAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("locals {\n  l0 = \"" + strings.Repeat("x", 1024) + "\"\n")
	for i := 1; i <= 64; i++ {
		fmt.Fprintf(&b, "  l%d = \"${local.l%d}${local.l%d}\"\n", i, i-1, i-1)
	}
	b.WriteString("  list0 = [\"a\", \"b\"]\n")
	for i := 1; i <= 64; i++ {
		fmt.Fprintf(&b, "  list%d = concat(local.list%d, local.list%d)\n", i, i-1, i-1)
	}
	b.WriteString("}\nresource \"aws_s3_bucket\" \"b\" {\n  bucket = local.l64\n  tags = local.list64\n  ok = local.l3\n  small = local.list3\n}\n")

	done := make(chan map[string]Resource, 1)
	go func() { done <- parsed(t, map[string]string{"main.tf": b.String()}) }()
	select {
	case rs := <-done:
		r := rs["./aws_s3_bucket.b"]
		require.True(t, r.Unknown["bucket"])
		require.True(t, r.Unknown["tags"])
		require.Len(t, r.Attrs["ok"].Str, 8*1024)
		require.Len(t, r.Attrs["small"].Items, 16)
	case <-time.After(10 * time.Second):
		t.Fatal("doubling locals were not bounded")
	}
}

// FuzzParse: no input may panic or hang the parser.
func FuzzParse(f *testing.F) {
	f.Add(`locals { a = local.b
 b = local.a }`, `x = 1`)
	f.Add(`variable "v" { default = [1, 2] }
resource "a" "b" { c = concat(var.v, var.v) }`, `v = ["x"]`)
	f.Add(`module "m" { source = "./" }`, ``)
	f.Add(`resource "a" "b" { dynamic "x" { content {} } }`, `y = jsondecode("{}")`)
	f.Fuzz(func(t *testing.T, tf, vars string) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = Parse(context.Background(), map[string]string{"m/main.tf": tf, "m/terraform.tfvars": vars, "m/sub/main.tf": tf})
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Parse did not return")
		}
	})
}

// One large local read by tens of thousands of attributes is a little source
// and a lot of work. The scan's budget is cumulative, so evaluation stops
// within bounded time, everything after is unknown, and the scan says so.
func TestParse_ScanBudgetBoundsAmplification(t *testing.T) {
	for _, fn := range []string{`split("", local.b)`, "upper(local.b)", "jsonencode(local.b)"} {
		var sb strings.Builder
		sb.WriteString("locals {\n b = \"" + strings.Repeat("a", 200<<10) + "\"\n}\nresource \"aws_s3_bucket\" \"x\" {\n")
		for n := 0; sb.Len() < 1<<20; n++ {
			fmt.Fprintf(&sb, "a%d = %s\n", n, fn)
		}
		sb.WriteString("}\n")
		start := time.Now()
		p := Parse(context.Background(), map[string]string{"main.tf": sb.String()})
		require.Less(t, time.Since(start), 20*time.Second, fn)
		require.True(t, p.Truncated, "%s: a spent budget is reported, never silent", fn)
	}
}

// A cancelled scan stops and reports itself truncated.
func TestParse_CancelledContextStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := Parse(ctx, map[string]string{"main.tf": `resource "aws_ebs_volume" "v" { encrypted = false }`})
	require.True(t, p.Truncated)
	require.Empty(t, p.Resources)
	res := Scan(ctx, map[string]string{"main.tf": `resource "aws_ebs_volume" "v" { encrypted = false }`})
	require.True(t, res.Truncated)
}

// Growth inside one expression is bounded too. Nested jsonencode doubles its
// input at every level from a few hundred bytes of literal, and a literal of
// tens of thousands of elements makes cty's conversions and distinct
// quadratic; both are unknown, fast.
func TestParse_FunctionCallsAreBounded(t *testing.T) {
	nested := `"` + strings.Repeat(`\"`, 8) + `"`
	for range maxCallDepth {
		nested = "jsonencode(" + nested + ")"
	}
	for name, expr := range map[string]string{
		"nested jsonencode":  nested,
		"quadratic distinct": "distinct(" + probeTuple(15000, false) + ")",
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			r := parsed(t, map[string]string{"main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  a = " + expr + "\n}\n"})["./aws_s3_bucket.b"]
			require.Less(t, time.Since(start), time.Second)
			require.True(t, r.Unknown["a"])
		})
	}
}

// A literal nested deeper than the caps is unknown, never evaluated: 26
// nested jsonencode calls would build gigabytes.
func TestParse_DeepExpressionsAreUnknown(t *testing.T) {
	calls := `"` + strings.Repeat(`\"`, 8) + `"`
	for range 26 {
		calls = "jsonencode(" + calls + ")"
	}
	r := parsed(t, map[string]string{"main.tf": "resource \"aws_s3_bucket\" \"b\" {\n  a = " + calls + "\n  b = upper(upper(\"x\"))\n  c = try(try(\"x\"))\n  d = try(try(try(\"x\")))\n}\n"})["./aws_s3_bucket.b"]
	require.True(t, r.Unknown["a"])
	require.Equal(t, "X", r.Attrs["b"].Str)
	require.Equal(t, "x", r.Attrs["c"].Str)
	require.True(t, r.Unknown["d"], "try nests at most maxTryDepth deep")
}

// The meter takes what each evaluation costs and stops once it is spent.
func TestMeter_SpendsTheBudget(t *testing.T) {
	m := newMeter(context.Background())
	m.left = 100
	require.True(t, m.charge(60))
	require.False(t, m.charge(60))
	require.True(t, m.stopped())
}

// A function's arguments are charged before it runs: distinct over a few
// hundred elements is charged the square, which exceeds a small budget even
// though its result is small.
func TestMeteredFunctions_ChargeQuadraticArguments(t *testing.T) {
	m := newMeter(context.Background())
	m.left = 50_000
	items := make([]cty.Value, 300)
	for i := range items {
		items[i] = cty.NumberIntVal(int64(i))
	}
	_, err := m.funcs["distinct"].Call([]cty.Value{cty.TupleVal(items)})
	require.ErrorIs(t, err, errBudget)
	require.True(t, m.stopped())
}

// probeTuple writes an n-element tuple literal, alternating numbers and
// strings when mixed.
func probeTuple(n int, mixed bool) string {
	var b strings.Builder
	b.WriteString("[")
	for i := range n {
		if mixed && i%2 == 1 {
			fmt.Fprintf(&b, "\"s%d\",", i)
		} else {
			fmt.Fprintf(&b, "%d,", i)
		}
	}
	b.WriteString("0]")
	return b.String()
}

// Functions receive their arguments converted to their parameter types, as
// HCL converts them: a tuple to a list or set, a number or bool to a string.
func TestParse_FunctionArgumentsAreConverted(t *testing.T) {
	r := parsed(t, map[string]string{"main.tf": `resource "aws_s3_bucket" "b" {
  sort     = sort(["b", "a"])
  distinct = distinct(["a", "a"])
  compact  = compact(["a", ""])
  zipmap   = zipmap(["a"], ["b"])
  element  = element(["a"], 0)
  upper    = upper(5)
  max      = max(1, "2")
  toset    = toset(["a", "a"])
}`})["./aws_s3_bucket.b"]
	require.Empty(t, r.Unknown)
	require.Equal(t, []string{"a", "b"}, r.Attrs["sort"].List)
	require.Equal(t, []string{"a"}, r.Attrs["distinct"].List)
	require.Equal(t, []string{"a"}, r.Attrs["compact"].List)
	require.Equal(t, "b", r.Attrs["zipmap"].Map["a"].Str)
	require.Equal(t, "a", r.Attrs["element"].Str)
	require.Equal(t, "5", r.Attrs["upper"].Str)
	require.Equal(t, int64(2), r.Attrs["max"].Num)
}

// try and can never turn a failure into a decided value: a fallback here may
// stand in for a function this scanner does not offer or a bound it hit, so
// the attribute is unknown, and a count that would read 0 leaves the resource
// declared (its existence unknown), never absent.
func TestParse_TryNeverDecidesOnAFallback(t *testing.T) {
	res := Scan(context.Background(), map[string]string{"main.tf": `
locals { acls = ["public-read"] }
resource "aws_s3_bucket" "b" { acl = try(sort(local.acls)[0], "private") }
resource "aws_s3_bucket" "c" {
  count = try(length(compact(["x"])), 0)
  acl   = "public-read"
}
resource "aws_s3_bucket" "d" { acl = try(format("%s", "public-read"), "private") }
resource "aws_s3_bucket" "e" { acl = can(format("%s", "x")) ? "private" : "public-read" }
`})
	got := map[string]bool{}
	for _, is := range res.Issues {
		got[is.Resource+" "+is.RuleID] = true
	}
	require.True(t, got["aws_s3_bucket.b iac-tf-s3-public-acl"], "sort works, so try takes its first expression")
	require.True(t, got["aws_s3_bucket.c iac-tf-s3-public-acl"])
	undecided := map[IssueKey]bool{}
	for _, k := range res.Undecided {
		undecided[k] = true
	}
	require.True(t, undecided[IssueKey{"aws_s3_bucket.d", "iac-tf-s3-public-acl"}], "an unavailable function in try is unknown, not the fallback")
	require.True(t, undecided[IssueKey{"aws_s3_bucket.e", "iac-tf-s3-public-acl"}])
}

// Each review probe finishes in well under a second and adds little heap: a
// nested try, a conditional unifying a huge mixed tuple, conversions of huge
// literals, and many attributes comparing two huge locals.
func TestParse_ReviewProbesAreBounded(t *testing.T) {
	nestedTry := func(depth int) string {
		leaf := `"x"`
		for range depth {
			leaf = "try(" + leaf + ")"
		}
		return leaf
	}
	big := probeTuple(15000, true)
	var o strings.Builder
	o.WriteString("{\n")
	for i := range 15000 {
		fmt.Fprintf(&o, "k%d = %d\n", i, i)
	}
	obj := o.String() + "}"
	var many strings.Builder
	many.WriteString("locals {\n  t = " + probeTuple(15000, false) + "\n  u = " + probeTuple(15000, false) + "\n}\n")
	for i := range 200 {
		fmt.Fprintf(&many, "resource \"aws_s3_bucket\" \"b%d\" {\n  a = local.t == local.u\n}\n", i)
	}
	one := func(expr string) string { return "resource \"aws_s3_bucket\" \"b\" {\n  a = " + expr + "\n}\n" }
	probes := []struct {
		name string
		src  string
	}{
		{"try depth 8", one(nestedTry(8))},
		{"try depth 16", one(nestedTry(16))},
		{"conditional 30k", one("(true ? " + probeTuple(30000, true) + " : tolist([])) == null")},
		{"tolist 15k", one("length(tolist(" + big + "))")},
		{"toset 15k", one("length(toset(" + big + "))")},
		{"tomap 15k", one("length(tomap(" + obj + "))")},
		{"repeated attributes", many.String()},
	}
	for _, probe := range probes {
		t.Run(probe.name, func(t *testing.T) {
			ctx := context.Background()
			start := time.Now()
			p := Parse(ctx, map[string]string{"main.tf": probe.src})
			require.Less(t, time.Since(start), time.Second)
			file, diags := hclsyntax.ParseConfig([]byte(probe.src), "main.tf", hcl.Pos{Line: 1, Column: 1})
			require.False(t, diags.HasErrors())
			dirs := map[string][]moduleFile{".": {{name: "main.tf", body: file.Body.(*hclsyntax.Body)}}}
			runtime.GC()
			var base runtime.MemStats
			runtime.ReadMemStats(&base)
			var peak atomic.Uint64
			stop := make(chan struct{})
			sampled := make(chan struct{})
			go func() {
				defer close(sampled)
				var ms runtime.MemStats
				for {
					runtime.ReadMemStats(&ms)
					if ms.HeapAlloc > peak.Load() {
						peak.Store(ms.HeapAlloc)
					}
					select {
					case <-stop:
						return
					case <-time.After(2 * time.Millisecond):
					}
				}
			}()
			evaluated := evaluateParsed(ctx, dirs, ScanOptions{})
			var final runtime.MemStats
			runtime.ReadMemStats(&final)
			close(stop)
			<-sampled
			peak.Store(max(peak.Load(), final.HeapAlloc))
			require.Less(t, peak.Load()-min(peak.Load(), base.HeapAlloc), uint64(50<<20), "heap grown during evaluation")
			require.Equal(t, p, evaluated)
			for _, r := range p.Resources {
				require.True(t, r.Unknown["a"] || p.Truncated, "%s: %v", r.Address, r.Attrs["a"])
			}
		})
	}
}

// No collection holds more than maxElements elements: a literal that does is
// unknown before it is evaluated, and so is a value a function builds past it.
func TestParse_CollectionSizeGate(t *testing.T) {
	r := parsed(t, map[string]string{"main.tf": "locals {\n  big = concat(" + probeTuple(600, false) + ", " + probeTuple(600, false) + ")\n}\n" +
		"resource \"aws_s3_bucket\" \"b\" {\n  literal = " + probeTuple(maxElements+1, false) + "\n  built = local.big\n  ok = " + probeTuple(maxElements-1, false) + "\n}\n"})["./aws_s3_bucket.b"]
	require.True(t, r.Unknown["literal"])
	require.True(t, r.Unknown["built"])
	require.Len(t, r.Attrs["ok"].Items, maxElements)
}

// Each size gate on its own: a literal past maxElements is out of bounds
// before evaluation, and a function result past it is refused.
func TestCollectionSizeGates(t *testing.T) {
	expr, diags := hclsyntax.ParseExpression([]byte(probeTuple(maxElements+1, false)), "x.tf", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors())
	require.True(t, outOfBounds(expr))

	m := newMeter(context.Background())
	half := make([]cty.Value, 600)
	for i := range half {
		half[i] = cty.NumberIntVal(int64(i))
	}
	_, err := m.funcs["concat"].Call([]cty.Value{cty.TupleVal(half), cty.TupleVal(half)})
	require.ErrorIs(t, err, errBudget)
	require.False(t, m.stopped(), "an oversized value is unknown; it does not spend the scan")
}
