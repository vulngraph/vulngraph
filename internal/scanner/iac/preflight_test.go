package iac

import (
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Input that would overflow the parser's stack is left out before parsing:
// deep parens, brackets, braces, interpolations, blocks and unary runs.
func TestPreflight_NestingCap(t *testing.T) {
	n := maxNesting + 1
	deep := map[string]string{
		"parens.tf":   "a = " + strings.Repeat("(", n) + "1" + strings.Repeat(")", n),
		"brackets.tf": "a = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n),
		"objs.tf":     "a = " + strings.Repeat("{a=", n) + "1" + strings.Repeat("}", n),
		"tmpl.tf":     "a = " + strings.Repeat(`"${`, n) + "1" + strings.Repeat(`}"`, n),
		"blocks.tf":   strings.Repeat("a {\n", n) + strings.Repeat("}\n", n),
		"minus.tf":    "a = " + strings.Repeat("- ", n) + "1",
		"not.tf":      "a = " + strings.Repeat("!", n) + "true",
	}
	deep["ok.tf"] = "a = " + strings.Repeat("(", maxNesting-1) + "1" + strings.Repeat(")", maxNesting-1)
	kept, gaps := Preflight(deep)
	require.Equal(t, []string{"ok.tf"}, keys(kept))
	require.Len(t, gaps, len(deep)-1)
}

// A repository's Terraform is capped in all; files past the cap, in name
// order, are left out.
func TestPreflight_TotalByteCap(t *testing.T) {
	big := strings.Repeat("#", maxRepoTerraformBytes/2)
	kept, gaps := Preflight(map[string]string{"a.tf": big, "b.tf": big, "c.tf": "x"})
	require.Equal(t, []string{"a.tf", "b.tf"}, keys(kept))
	require.Contains(t, gaps, "c.tf")
}

func keys(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The nesting scan reads the lexical structure: brackets in strings, comments
// and heredocs do not count, closers there do not hide real depth, and the
// operator chains the parser recurses into (conditionals, binary and unary
// operators) count per expression.
func TestNestingDepth_LexicalStructure(t *testing.T) {
	n := maxNesting + 1
	for name, tc := range map[string]struct {
		src  string
		over bool
	}{
		"closers in strings":        {"a = " + strings.Repeat(`[")", `, n) + "1" + strings.Repeat("]", n), true},
		"closers in comments":       {"a = " + strings.Repeat("[ # )\n", n) + "1" + strings.Repeat("]", n), true},
		"ternary chain":             {"a = " + strings.Repeat("x ? 1 : ", n) + "2", true},
		"binary chain":              {"a = " + strings.Repeat("1 + ", n) + "1", true},
		"interpolation in string":   {"a = \"" + strings.Repeat("${", n) + "1" + strings.Repeat("}", n) + "\"", true},
		"nested if directives":      {"a = \"" + strings.Repeat("%{if true}", n) + "x" + strings.Repeat("%{endif}", n) + "\"", true},
		"splat chain":               {"a = x" + strings.Repeat("[*]", n), true},
		"splats in a list":          {"a = [" + strings.Repeat("x[*].y, ", 1000) + "]", false},
		"attribute splat chain":     {"a = x" + strings.Repeat(".*", n), true},
		"sequential directives":     {"a = \"" + strings.Repeat("%{if true}x%{endif}", 1000) + "\"", false},
		"dash separator comment":    {"# " + strings.Repeat("-", 300) + "\nresource \"a\" \"b\" {}\n", false},
		"parens in a heredoc":       {"x = <<EOF\n" + strings.Repeat("(", 300) + "\nEOF\ny = 1\n", false},
		"parens in a string":        {"x = \"" + strings.Repeat("(", 300) + "\"\n", false},
		"many attributes":           {strings.Repeat("a = b == c && d != e\n", 1000), false},
		"long list":                 {"a = [" + strings.Repeat("\"x-y\", ", 2000) + "]", false},
		"heredoc id with a hyphen":  {"a = <<EOT-X\n" + strings.Repeat("(", 300) + "\nEOT-X\nb = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n) + "\n", true},
		"heredoc id in unicode":     {"a = <<ÉOF\n\"\nÉOF\nb = " + strings.Repeat("[", n) + "1" + strings.Repeat("]", n) + "\nc = \"x\"\n", true},
		"operators carried inward":  {"a = " + strings.Repeat(strings.Repeat("!", 120)+"(", 120) + "true" + strings.Repeat(")", 120), true},
		"chain then a deep operand": {"a = " + strings.Repeat("1 + ", 130) + strings.Repeat("(", 130) + "1" + strings.Repeat(")", 130), true},
		"products under a sum":      {"a = " + strings.Repeat("x * ", 130) + "x" + strings.Repeat(" + x", 130), true},
		"hyphenated names":          {"a = (\n" + strings.Repeat("  module.my-very-long-module-name.out-put-value-x +\n", 30) + "  0\n)\n", false},
		"long && of comparisons":    {"condition = (\n" + strings.Repeat("  var.v != \"x\" &&\n", 140) + "  true\n)\n", false},
		"real modules":              {strings.Repeat(realVPC, 200), false},
	} {
		require.Equal(t, tc.over, nestingDepth(tc.src) > maxNesting, "%s: depth %d", name, nestingDepth(tc.src))
	}
}

// realVPC is real-world Terraform (terraform-aws-modules style): the scan must
// leave it, and many copies of it, well under the cap.
const realVPC = `
locals {
  len_public_subnets = max(length(var.public_subnets), length(var.public_subnet_ipv6_prefixes))
  max_subnet_length = max(
    local.len_private_subnets,
    local.len_public_subnets,
    local.len_elasticache_subnets,
    local.len_database_subnets,
    local.len_redshift_subnets,
  )
  vpc_id     = try(aws_vpc_ipv4_cidr_block_association.this[0].vpc_id, aws_vpc.this[0].id, "")
  create_vpc = var.create_vpc && var.putin_khuylo
  nat_gateway_ips = var.reuse_nat_ips ? var.external_nat_ip_ids : aws_eip.nat[*].id
}

resource "aws_subnet" "public" {
  count = local.create_public_subnets && (!var.one_nat_gateway_per_az || local.len_public_subnets >= length(var.azs)) ? local.len_public_subnets : 0

  assign_ipv6_address_on_creation = var.enable_ipv6 && var.public_subnet_ipv6_native ? true : var.public_subnet_assign_ipv6_address_on_creation
  availability_zone    = length(regexall("^[a-z]{2}-", element(var.azs, count.index))) > 0 ? element(var.azs, count.index) : null
  cidr_block           = var.public_subnet_ipv6_native ? null : element(concat(var.public_subnets, [""]), count.index)
  ipv6_cidr_block      = var.enable_ipv6 && length(var.public_subnet_ipv6_prefixes) > 0 ? cidrsubnet(aws_vpc.this[0].ipv6_cidr_block, 8, var.public_subnet_ipv6_prefixes[count.index]) : null

  tags = merge(
    {
      Name = try(
        var.public_subnet_names[count.index],
        format("${var.name}-${var.public_subnet_suffix}-%s", element(var.azs, count.index))
      )
    },
    var.tags,
    var.public_subnet_tags,
    lookup(var.public_subnet_tags_per_az, element(var.azs, count.index), {})
  )
}

/* block comment with ((((( and "quotes */
resource "aws_iam_policy" "p" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [for s in var.statements : {
      Effect   = "Allow"
      Action   = s.actions
      Resource = ["arn:${data.aws_partition.current.partition}:s3:::${var.bucket}/*"]
      Condition = s.condition != null ? { StringEquals = { "aws:SourceVpce" = s.vpce } } : null
    } if s.enabled]
  })
}

resource "aws_launch_template" "lt" {
  user_data = base64encode(<<-EOT
    #!/bin/bash
    set -o xtrace
    echo "it's ((( a test
    %{ for k, v in var.labels ~}
    echo "${k}=${v}" >> /etc/eks/labels
    %{ endfor ~}
    %{ if var.enable_bootstrap ~}
    /etc/eks/bootstrap.sh ${var.cluster_name} --b64-cluster-ca ${var.cluster_ca} --kubelet-extra-args '--node-labels=${join(",", [for k, v in var.labels : "${k}=${v}"])}'
    %{ endif ~}
    EOT
  )

  dynamic "block_device_mappings" {
    for_each = var.block_device_mappings
    content {
      device_name = try(block_device_mappings.value.device_name, null)
      dynamic "ebs" {
        for_each = try([block_device_mappings.value.ebs], [])
        content {
          volume_size = try(ebs.value.volume_size, null)
          encrypted   = try(ebs.value.encrypted, null)
        }
      }
    }
  }
}

resource "aws_eks_cluster" "this" {
  count = local.create ? 1 : 0
  name  = var.cluster_name
  role_arn = local.cluster_role
  version  = var.cluster_version
  vpc_config {
    security_group_ids      = compact(distinct(concat(var.cluster_additional_security_group_ids, [local.cluster_security_group_id])))
    subnet_ids              = coalescelist(var.control_plane_subnet_ids, var.subnet_ids)
    endpoint_private_access = var.cluster_endpoint_private_access
    public_access_cidrs     = var.cluster_endpoint_public_access_cidrs
  }
  dynamic "encryption_config" {
    for_each = local.enable_cluster_encryption_config ? [var.cluster_encryption_config] : []
    content {
      provider {
        key_arn = var.create_kms_key ? module.kms.key_arn : encryption_config.value.provider_key_arn
      }
      resources = encryption_config.value.resources
    }
  }
  depends_on = [
    aws_iam_role_policy_attachment.this,
    aws_security_group_rule.cluster,
    aws_security_group_rule.node,
    aws_cloudwatch_log_group.this,
    aws_iam_policy.cni_ipv6_policy,
  ]
}

variable "x" {
  type = list(object({ a = string, b = optional(number, 1), c = optional(map(list(string)), {}) }))
  validation {
    condition = alltrue([
      for v in var.x : contains(["a", "b", "c"], v.a) && (v.b == null || (v.b >= 0 && v.b <= 100))
    ])
    error_message = "Bad value: must be one of a, b, c and 0-100%."
  }
}

output "o" {
  value = { for k, v in module.node_groups : k => { arn = v.arn, ids = v.ids[*].id, x = !v.disabled } }
  # trailing comment ---------------------------------------------------------------------------
}
`
