package iac

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsLocalModuleSource(t *testing.T) {
	tests := []struct {
		source string
		local  bool
	}{
		{"./modules/vpc", true},
		{"../shared/vpc", true},
		{"git::https://github.com/org/tf-modules.git//vpc?ref=v3", false},
		{"github.com/org/tf-modules//vpc", false},
		{"terraform-aws-modules/vpc/aws", false},
		{"app.terraform.io/org/vpc/aws", false},
		{"https://example.com/vpc.zip", false},
		{"s3::https://s3.amazonaws.com/bucket/vpc.zip", false},
		{"gcs::https://www.googleapis.com/storage/v1/bucket/vpc.zip", false},
		{"modules/vpc", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.source, func(t *testing.T) {
			assert.Equal(t, tt.local, IsLocalModuleSource(tt.source))
		})
	}
}

func TestParseTFModuleCalls(t *testing.T) {
	const tf = `
module "net" {
  source = "git::https://github.com/org/tf-modules.git//vpc?ref=v3"
  tags = {
    source = "decoy"
  }
}

# module "commented" { source = "./x" }
module "reg" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.1.0"
  providers = {
    aws = aws.eu
  }
}

module "local" {
  source = "./modules/vpc" # trailing comment with } brace
}

module "dyn" {
  count = 1
}
`
	got, truncated := ParseTFModuleCalls("infra/main.tf", []byte(tf))
	assert.False(t, truncated)
	assert.Equal(t, []ModuleCall{
		{File: "infra/main.tf", Name: "net", Source: "git::https://github.com/org/tf-modules.git//vpc?ref=v3", Ref: "v3", Remote: true},
		{File: "infra/main.tf", Name: "reg", Source: "terraform-aws-modules/vpc/aws", Ref: "5.1.0", Remote: true},
		{File: "infra/main.tf", Name: "local", Source: "./modules/vpc"},
	}, got)
}

func TestParseModulePath(t *testing.T) {
	tests := []struct {
		path string
		want []string
		ok   bool
	}{
		{"module.net", []string{"net"}, true},
		{"module.a.module.b", []string{"a", "b"}, true},
		{`module.a["eu.west"].module.b[0]`, []string{"a", "b"}, true},
		{`module.a["x]y"]`, []string{"a"}, true},
		{"", nil, false},
		{"data.x", nil, false},
		{"module.", nil, false},
		{"module.a.", nil, false},
		{"module.a[0", nil, false},
		{"module.a.resource", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got, ok := ParseModulePath(tt.path)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestModuleIndexAttribute(t *testing.T) {
	calls := []ModuleCall{
		{File: "main.tf", Name: "net", Source: "git::https://github.com/org/tf-modules.git//vpc?ref=v3", Ref: "v3", Remote: true},
		{File: "main.tf", Name: "vpc", Source: "./modules/vpc"},
		{File: "main.tf", Name: "a", Source: "./modules/a"},
		{File: "main.tf", Name: "r", Source: "./modules/r"},
		{File: "modules/a/main.tf", Name: "b", Source: "../b"},
		{File: "modules/r/main.tf", Name: "ext", Source: "registry/x/aws", Ref: "1.0.0", Remote: true},
	}
	dirs := map[string][]string{
		".":           {"aws_security_group.this"},
		"modules/vpc": {"aws_security_group.this"},
		"modules/b":   {"aws_iam_role.b"},
		"modules/a":   {"aws_iam_role.a_only"},
	}
	idx := NewModuleIndex(calls, dirs)

	tests := []struct {
		name    string
		module  string
		address string
		want    ModuleAttribution
		ok      bool
	}{
		{"remote module is not credited by a same-named root declaration", "module.net", "aws_security_group.this",
			ModuleAttribution{Remote: true, Source: calls[0].Source, Ref: "v3"}, true},
		{"local module declaring the address", `module.vpc["a"]`, "aws_security_group.this", ModuleAttribution{}, true},
		{"local module not declaring the address", "module.vpc", "aws_iam_role.b", ModuleAttribution{}, false},
		{"nested local chain", "module.a.module.b", "aws_iam_role.b", ModuleAttribution{}, true},
		{"nested local chain, address in the outer module only", "module.a.module.b", "aws_iam_role.a_only", ModuleAttribution{}, false},
		{"local then remote", "module.r.module.ext", "aws_s3_bucket.x",
			ModuleAttribution{Remote: true, Source: "registry/x/aws", Ref: "1.0.0"}, true},
		{"remote then anything inside it", "module.net.module.inner", "aws_s3_bucket.x",
			ModuleAttribution{Remote: true, Source: calls[0].Source, Ref: "v3"}, true},
		{"second segment is not called from the first module's directory", "module.a.module.ext", "aws_s3_bucket.x", ModuleAttribution{}, false},
		{"unknown module", "module.ghost", "aws_security_group.this", ModuleAttribution{}, false},
		{"not a module path", "garbage", "aws_security_group.this", ModuleAttribution{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := idx.Attribute(tt.module, tt.address)
			require.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestModuleIndexAttribute_SameNameDifferentSources(t *testing.T) {
	remoteCall := ModuleCall{File: "a/main.tf", Name: "net", Source: "registry/x/aws", Ref: "1", Remote: true}
	localB := ModuleCall{File: "b/main.tf", Name: "net", Source: "./net"}
	localC := ModuleCall{File: "c/main.tf", Name: "net", Source: "./net"}
	const addr = "aws_security_group.this"

	t.Run("remote in one root, local in another is at most medium", func(t *testing.T) {
		idx := NewModuleIndex([]ModuleCall{remoteCall, localB}, map[string][]string{"b/net": {addr}})
		got, ok := idx.Attribute("module.net", addr)
		require.True(t, ok)
		assert.Equal(t, ModuleAttribution{Remote: true, Source: "registry/x/aws", Ref: "1"}, got)
	})
	t.Run("two local directories where only one declares it is dropped", func(t *testing.T) {
		idx := NewModuleIndex([]ModuleCall{localB, localC}, map[string][]string{"b/net": {addr}})
		_, ok := idx.Attribute("module.net", addr)
		assert.False(t, ok)
	})
	t.Run("two local directories that both declare it stay local", func(t *testing.T) {
		idx := NewModuleIndex([]ModuleCall{localB, localC}, map[string][]string{"b/net": {addr}, "c/net": {addr}})
		got, ok := idx.Attribute("module.net", addr)
		require.True(t, ok)
		assert.Equal(t, ModuleAttribution{}, got)
	})
	t.Run("the same local call in two files stays local", func(t *testing.T) {
		same := ModuleCall{File: "b/other.tf", Name: "net", Source: "./net"}
		idx := NewModuleIndex([]ModuleCall{localB, same}, map[string][]string{"b/net": {addr}})
		got, ok := idx.Attribute("module.net", addr)
		require.True(t, ok)
		assert.Equal(t, ModuleAttribution{}, got)
	})
}

func TestParseTFModuleCalls_Syntax(t *testing.T) {
	tests := []struct {
		name string
		tf   string
		want []string // "name=source"
	}{
		{"block comment hides a module", "/* module \"x\" {\n source = \"./x\"\n} */\nmodule \"y\" {\n source = \"./y\"\n}\n", []string{"y=./y"}},
		{"unterminated block comment", "module \"y\" {\n source = \"./y\"\n}\n/* module \"z\" {", []string{"y=./y"}},
		{"heredoc hides a module", "resource \"a\" \"b\" {\n  user_data = <<EOF\nmodule \"h\" {\n  source = \"./h\"\n}\nEOF\n}\nmodule \"y\" {\n source = \"./y\"\n}\n", []string{"y=./y"}},
		{"indented heredoc before the real source", "module \"y\" {\n  doc = <<-EOT\n    source = \"./decoy\"\n  EOT\n  source = \"./y\"\n}\n", []string{"y=./y"}},
		{"source only as a top-level attribute", "module \"y\" {\n  cfg = {\n    source = \"./decoy\"\n  }\n}\n", nil},
		{"interpolated source is skipped", "module \"y\" {\n source = \"${path.module}/y\"\n}\nmodule \"z\" {\n source = \"./z\"\n}\n", []string{"z=./z"}},
		{"module header inside a resource is not a header", "resource \"a\" \"b\" {\n module \"y\" {\n source = \"./y\"\n }\n}\n", nil},
		{"one-line block", "module \"y\" { source = \"./y\" }\n", []string{"y=./y"}},
		{"unclosed block yields nothing", "module \"y\" {\n source = \"./y\"\n", nil},
		{"unclosed string stays on its line", "x = \"abc\nmodule \"y\" {\n source = \"./y\"\n}\n", []string{"y=./y"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls, _ := ParseTFModuleCalls("main.tf", []byte(tt.tf))
			var got []string
			for _, c := range calls {
				got = append(got, c.Name+"="+c.Source)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseTFModuleCalls_HostileInputIsLinear(t *testing.T) {
	const mib = 1 << 20
	inputs := map[string]string{
		"unclosed headers":    strings.Repeat("module \"a\" {\n", mib/14),
		"closed headers":      strings.Repeat("module \"a\" {\n source = \"./a\"\n}\n", mib/30),
		"unclosed heredocs":   strings.Repeat("x = <<EOF\n", mib/10),
		"unclosed block cmts": strings.Repeat("/* module \"a\" {\n", mib/17),
		"unclosed strings":    strings.Repeat("module \"a\" { source = \"\n", mib/25),
		"long whitespace":     "module" + strings.Repeat(" ", mib) + "\"a\" {",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			calls, _ := ParseTFModuleCalls("main.tf", []byte(in))
			assert.Less(t, time.Since(start), 2*time.Second)
			assert.LessOrEqual(t, len(calls), MaxModuleCallsPerFile)
		})
	}
}

func TestParseTFModuleCalls_FileCap(t *testing.T) {
	in := strings.Repeat("module \"a\" {\n source = \"./a\"\n}\n", MaxModuleCallsPerFile+10)
	calls, truncated := ParseTFModuleCalls("main.tf", []byte(in))
	assert.Len(t, calls, MaxModuleCallsPerFile)
	assert.True(t, truncated)
}
