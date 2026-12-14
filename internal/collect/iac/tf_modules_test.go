package iac

import (
	"testing"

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
	got := ParseTFModuleCalls("infra/main.tf", []byte(tf))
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

func TestModuleIndexAttribute_LocalBeatsRemote(t *testing.T) {
	idx := NewModuleIndex([]ModuleCall{
		{File: "a/main.tf", Name: "net", Source: "registry/x/aws", Ref: "1", Remote: true},
		{File: "b/main.tf", Name: "net", Source: "./net"},
	}, map[string][]string{"b/net": {"aws_security_group.this"}})
	got, ok := idx.Attribute("module.net", "aws_security_group.this")
	require.True(t, ok)
	assert.Equal(t, ModuleAttribution{}, got)
}
