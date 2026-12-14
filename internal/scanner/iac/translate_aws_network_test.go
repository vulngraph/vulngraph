package iac

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	awsNetV = OutcomeViolates
	awsNetC = OutcomeClean
	awsNetU = OutcomeUnknown
)

// awsNetRequire runs the REAL live checks on a REAL snippet and requires each
// listed check's outcome on resource.
func awsNetRequire(t *testing.T, tf, resource string, want map[string]Outcome) {
	t.Helper()
	got := postureOutcomes(t, map[string]string{"main.tf": tf})
	require.Contains(t, got, resource, "resource %s was not translated", resource)
	for id, w := range want {
		o, ok := got[resource][id]
		require.True(t, ok, "check %s does not apply to %s", id, resource)
		require.Equal(t, w, o, "%s on %s", id, resource)
	}
}

// awsNetDeclared returns the declared asset of resource.
func awsNetDeclared(t *testing.T, tf, resource string) asset.Asset {
	t.Helper()
	rs, errs := parseFiles(map[string]string{"main.tf": tf})
	require.Nil(t, errs)
	for _, d := range Translate(rs) {
		if d.Resource.ResourceKey() == resource {
			return d.Asset
		}
	}
	require.Failf(t, "not translated", "%s", resource)
	return asset.Asset{}
}

func TestPosture_AWSSecurityGroup(t *testing.T) {
	const open = `
resource "aws_security_group" "web" {
  name = "launch-wizard-1"
  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_vpc_security_group_ingress_rule" "db" {
  security_group_id = aws_security_group.web.id
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_ipv4         = "0.0.0.0/0"
}
`
	awsNetRequire(t, strings.Replace(open, "from_port        = 22", "from_port        = 4294967318", 1), "aws_security_group.web", map[string]Outcome{"aws-security-group-world-open-admin-port": awsNetU})
	awsNetRequire(t, strings.Replace(open, "to_port          = 22", "to_port          = -2147483649", 1), "aws_security_group.web", map[string]Outcome{"aws-security-group-world-open-admin-port": awsNetU})
	awsNetRequire(t, open, "aws_security_group.web", map[string]Outcome{
		"aws-security-group-world-open-admin-port": awsNetV, // the IPv6 world range counts
		"aws-security-group-unrestricted-egress":   awsNetV,
		"aws-sg-open-database-ports":               awsNetV, // merged from the separate rule resource
		"aws-sg-open-all-ports":                    awsNetC,
		"aws-sg-launch-wizard":                     awsNetV,
		"aws-sg-many-rules":                        awsNetC,
		"aws-sg-default-allows-traffic":            awsNetC,
	})

	awsNetRequire(t, `
resource "aws_security_group" "all" { name = "all" }
resource "aws_security_group_rule" "all" {
  type              = "ingress"
  security_group_id = aws_security_group.all.id
  protocol          = "all"
  from_port         = 0
  to_port           = 65535
  cidr_blocks       = ["0.0.0.0/0"]
}`, "aws_security_group.all", map[string]Outcome{"aws-sg-open-all-ports": awsNetV})

	const closed = `
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
resource "aws_security_group_rule" "pl" {
  type              = "ingress"
  security_group_id = aws_security_group.web.id
  protocol          = "tcp"
  from_port         = 22
  to_port           = 22
  prefix_list_ids   = ["pl-1"]
}
`
	awsNetRequire(t, closed, "aws_security_group.web", map[string]Outcome{
		// Terraform revokes AWS's allow-all egress: no egress declared is none.
		"aws-security-group-unrestricted-egress":   awsNetC,
		"aws-security-group-world-open-admin-port": awsNetC,
		"aws-sg-open-database-ports":               awsNetC,
		"aws-sg-open-all-ports":                    awsNetC,
		"aws-sg-open-high-risk-ports":              awsNetC,
		"aws-sg-open-unauthorized-port":            awsNetC,
		"aws-sg-ingress-specific-public-source":    awsNetC,
		"aws-sg-wide-public-ipv4-range":            awsNetC,
		"aws-sg-many-rules":                        awsNetC,
		"aws-sg-launch-wizard":                     awsNetC,
	})

	const unknown = `
variable "cidrs" {}
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.cidrs
  }
  dynamic "egress" {
    for_each = []
    content {}
  }
}
`
	// Unknown rules leave the direction's keys out entirely, never "[]".
	require.Equal(t, map[string]string{"description": "Managed by Terraform"}, awsNetDeclared(t, unknown, "aws_security_group.web").Metadata)
	awsNetRequire(t, unknown, "aws_security_group.web", map[string]Outcome{
		"aws-sg-many-rules":                        awsNetU,
		"aws-security-group-world-open-admin-port": awsNetU,
		"aws-security-group-unrestricted-egress":   awsNetU,
	})

	// A rule whose target group is not known may belong to any group.
	const uncertain = `
variable "sg" {}
resource "aws_security_group" "web" { name = "web" }
resource "aws_vpc_security_group_ingress_rule" "x" {
  security_group_id = var.sg
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}
`
	m := awsNetDeclared(t, uncertain, "aws_security_group.web").Metadata
	require.NotContains(t, m, "ingress")
	require.NotContains(t, m, "ingress_rules")
	require.Equal(t, "[]", m["egress"], "an ingress rule leaves egress known")
	awsNetRequire(t, uncertain, "aws_security_group.web", map[string]Outcome{
		"aws-security-group-world-open-admin-port": awsNetU,
		"aws-sg-open-all-ports":                    awsNetU,
		"aws-security-group-unrestricted-egress":   awsNetC,
	})
}

func TestPosture_AWSDefaultSecurityGroup(t *testing.T) {
	awsNetRequire(t, `
resource "aws_default_security_group" "d" {
  vpc_id = "vpc-1"
  ingress {
    protocol  = -1
    self      = true
    from_port = 0
    to_port   = 0
  }
}`, "aws_default_security_group.d", map[string]Outcome{"aws-sg-default-allows-traffic": awsNetV})
	awsNetRequire(t, `resource "aws_default_security_group" "d" { vpc_id = "vpc-1" }`,
		"aws_default_security_group.d", map[string]Outcome{"aws-sg-default-allows-traffic": awsNetC})
	awsNetRequire(t, `
variable "rules" {}
resource "aws_default_security_group" "d" { ingress = var.rules }`,
		"aws_default_security_group.d", map[string]Outcome{"aws-sg-default-allows-traffic": awsNetU})
}

func TestPosture_AWSInstance(t *testing.T) {
	awsNetRequire(t, `
resource "aws_instance" "i" {
  ami               = "ami-1"
  source_dest_check = false
  metadata_options { http_tokens = "optional" }
  network_interface {
    network_interface_id = "eni-1"
    device_index         = 0
  }
  network_interface {
    network_interface_id = "eni-2"
    device_index         = 1
  }
}`, "aws_instance.i", map[string]Outcome{
		"aws-ec2-imdsv2-not-required": awsNetV,
		"aws-ec2-no-iam-role":         awsNetV,
		"aws-ec2-multiple-enis":       awsNetV,
		// The primary interface is an existing ENI with its own setting.
		"aws-ec2-eni-source-dest-check-disabled": awsNetU,
	})
	awsNetRequire(t, `
resource "aws_instance" "i" {
  ami                  = "ami-1"
  source_dest_check    = false
  iam_instance_profile = aws_iam_instance_profile.p.name
  metadata_options { http_tokens = "required" }
}`, "aws_instance.i", map[string]Outcome{
		"aws-ec2-eni-source-dest-check-disabled": awsNetV,
		"aws-ec2-imdsv2-not-required":            awsNetC,
		"aws-ec2-no-iam-role":                    awsNetC,
		// A launch time and a public IP exist only once the instance runs.
		"aws-ec2-instance-too-old":                      awsNetU,
		"aws-ec2-internet-facing-with-instance-profile": awsNetU,
		"aws-ec2-multiple-enis":                         awsNetC,
		"aws-eks-node-imdsv1-registry-write":            awsNetC,
	})
	awsNetRequire(t, `
resource "aws_instance" "i" { ami = "ami-1" }`, "aws_instance.i", map[string]Outcome{
		"aws-ec2-eni-source-dest-check-disabled": awsNetC,
		// Unset, IMDS follows the AMI or the account default.
		"aws-ec2-imdsv2-not-required": awsNetU,
		"aws-ec2-public-ip":           awsNetU,
		"aws-ec2-paravirtual":         awsNetU,
	})
	awsNetRequire(t, `
variable "profile" {}
resource "aws_instance" "i" {
  iam_instance_profile = var.profile
  launch_template { id = "lt-1" }
}
resource "aws_network_interface_attachment" "a" {
  instance_id          = aws_instance.i.id
  network_interface_id = "eni-9"
  device_index         = 1
}`, "aws_instance.i", map[string]Outcome{
		"aws-ec2-no-iam-role":                    awsNetU,
		"aws-ec2-multiple-enis":                  awsNetU,
		"aws-ec2-eni-source-dest-check-disabled": awsNetU,
	})
}

func TestPosture_AWSLaunchTemplate(t *testing.T) {
	awsNetRequire(t, `
resource "aws_launch_template" "lt" {
  name = "lt"
  metadata_options { http_tokens = "optional" }
  network_interfaces { associate_public_ip_address = true }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs { encrypted = "false" }
  }
}`, "aws_launch_template.lt", map[string]Outcome{
		"aws-ec2-launch-template-imdsv1":          awsNetV,
		"aws-ec2-launch-template-public-ip":       awsNetV,
		"aws-ec2-launch-template-unencrypted-ebs": awsNetV,
	})
	awsNetRequire(t, `
resource "aws_launch_template" "lt" {
  name = "lt"
  network_interfaces { associate_public_ip_address = false }
  block_device_mappings {
    device_name = "/dev/xvda"
    ebs { volume_size = 8 }
  }
}`, "aws_launch_template.lt", map[string]Outcome{
		// A template that imposes nothing is not an IMDSv1 template.
		"aws-ec2-launch-template-imdsv1":          awsNetC,
		"aws-ec2-launch-template-public-ip":       awsNetC,
		"aws-ec2-launch-template-unencrypted-ebs": awsNetC,
	})
	awsNetRequire(t, `
variable "tokens" {}
variable "public" {}
resource "aws_launch_template" "lt" {
  metadata_options { http_tokens = var.tokens }
  network_interfaces { associate_public_ip_address = var.public }
}`, "aws_launch_template.lt", map[string]Outcome{
		"aws-ec2-launch-template-imdsv1":    awsNetU,
		"aws-ec2-launch-template-public-ip": awsNetU,
	})
}

func TestPosture_AWSLoadBalancer(t *testing.T) {
	awsNetRequire(t, `
resource "aws_lb" "lb" {
  name    = "lb"
  subnets = ["subnet-1"]
}
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.lb.arn
  port              = 80
  default_action { type = "forward" }
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.lb.arn
  port              = 443
  protocol          = "HTTPS"
  default_action { type = "forward" }
}`, "aws_lb.lb", map[string]Outcome{
		"aws-alb-internet-facing":             awsNetV,
		"aws-alb-access-logs-disabled":        awsNetV,
		"aws-elb-alb-invalid-headers-allowed": awsNetV,
		"aws-elb-no-deletion-protection":      awsNetV,
		"aws-elb-http-no-https-redirect":      awsNetV,
		"aws-elb-single-az":                   awsNetV,
		// Unset, a TLS listener gets ELBSecurityPolicy-2016-08.
		"aws-elb-weak-tls-policy":        awsNetV,
		"aws-elbv2-listener-no-fips-tls": awsNetV,
		"aws-elbv2-listener-no-pqc-tls":  awsNetV,
		"aws-elb-desync-mitigation-weak": awsNetC,
		"aws-elbv2-no-listeners":         awsNetC,
	})
	awsNetRequire(t, `
resource "aws_alb" "lb" {
  name                       = "lb"
  internal                   = true
  subnets                    = ["subnet-1", "subnet-2"]
  enable_deletion_protection = true
  drop_invalid_header_fields = true
  access_logs {
    bucket  = "logs"
    enabled = true
  }
}
resource "aws_alb_listener" "http" {
  load_balancer_arn = aws_alb.lb.arn
  port              = 80
  default_action {
    type = "redirect"
    redirect {
      protocol    = "HTTPS"
      port        = "443"
      status_code = "HTTP_301"
    }
  }
}
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_alb.lb.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-2021-06"
  default_action { type = "forward" }
}`, "aws_alb.lb", map[string]Outcome{
		"aws-alb-internet-facing":             awsNetC,
		"aws-alb-access-logs-disabled":        awsNetC,
		"aws-elb-alb-invalid-headers-allowed": awsNetC,
		"aws-elb-no-deletion-protection":      awsNetC,
		"aws-elb-http-no-https-redirect":      awsNetC,
		"aws-elb-single-az":                   awsNetC,
		"aws-elb-weak-tls-policy":             awsNetC,
		"aws-elb-desync-mitigation-weak":      awsNetC,
	})
	awsNetRequire(t, `
resource "aws_lb" "nlb" {
  load_balancer_type = "network"
  subnets            = ["subnet-1", "subnet-2"]
}
resource "aws_lb_listener" "tcp" {
  load_balancer_arn = aws_lb.nlb.arn
  port              = 5432
  protocol          = "TCP"
  default_action { type = "forward" }
}`, "aws_lb.nlb", map[string]Outcome{
		"aws-elb-plaintext-listener": awsNetV,
		"aws-elbv2-no-listeners":     awsNetC,
	})
	awsNetRequire(t, `
resource "aws_lb" "nlb" { load_balancer_type = "network" }`,
		"aws_lb.nlb", map[string]Outcome{"aws-elbv2-no-listeners": awsNetV, "aws-elb-single-az": awsNetU})
	awsNetRequire(t, `
variable "internal" {}
variable "lb" {}
resource "aws_lb" "lb" { internal = var.internal }
resource "aws_lb_listener" "x" {
  load_balancer_arn = var.lb
  port              = 80
  default_action { type = "forward" }
}`, "aws_lb.lb", map[string]Outcome{
		"aws-alb-internet-facing":        awsNetU,
		"aws-elbv2-no-listeners":         awsNetU,
		"aws-elb-http-no-https-redirect": awsNetU,
		"aws-elb-weak-tls-policy":        awsNetU,
	})
}

func TestPosture_AWSEKSCluster(t *testing.T) {
	awsNetRequire(t, `
resource "aws_eks_cluster" "c" {
  name    = "c"
  version = "1.24"
  vpc_config { subnet_ids = ["a"] }
}`, "aws_eks_cluster.c", map[string]Outcome{
		"aws-eks-public-endpoint":           awsNetV, // the API default allowlist is 0.0.0.0/0
		"aws-eks-private-endpoint-disabled": awsNetV,
		// Unset, EKS picks the authentication mode, and its default has changed.
		"aws-eks-auth-configmap-only":    awsNetU,
		"aws-eks-secrets-not-encrypted":  awsNetV,
		"aws-eks-audit-logging-disabled": awsNetV,
		"aws-eks-unsupported-version":    awsNetV,
	})
	awsNetRequire(t, `
resource "aws_eks_cluster" "c" {
  name    = "c"
  version = "1.35"
  vpc_config {
    subnet_ids              = ["a"]
    endpoint_public_access  = false
    endpoint_private_access = true
  }
  access_config { authentication_mode = "API" }
  encryption_config {
    resources = ["secrets"]
    provider { key_arn = aws_kms_key.k.arn }
  }
  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]
}`, "aws_eks_cluster.c", map[string]Outcome{
		"aws-eks-public-endpoint":               awsNetC,
		"aws-eks-public-endpoint-enabled":       awsNetC,
		"aws-eks-public-endpoint-restricted":    awsNetC,
		"aws-eks-private-endpoint-disabled":     awsNetC,
		"aws-eks-auth-configmap-only":           awsNetC,
		"aws-eks-secrets-not-encrypted":         awsNetC,
		"aws-eks-audit-logging-disabled":        awsNetC,
		"aws-eks-control-plane-logs-incomplete": awsNetC,
		"aws-eks-unsupported-version":           awsNetC,
	})
	awsNetRequire(t, `
resource "aws_eks_cluster" "c" {
  vpc_config { subnet_ids = ["a"] }
  enabled_cluster_log_types = ["audit"]
  access_config { authentication_mode = "CONFIG_MAP" }
}`, "aws_eks_cluster.c", map[string]Outcome{"aws-eks-control-plane-logs-incomplete": awsNetV, "aws-eks-auth-configmap-only": awsNetV})
	awsNetRequire(t, `
variable "public" {}
variable "mode" {}
variable "logs" {}
resource "aws_eks_cluster" "c" {
  vpc_config { endpoint_public_access = var.public }
  access_config { authentication_mode = var.mode }
  enabled_cluster_log_types = var.logs
}`, "aws_eks_cluster.c", map[string]Outcome{
		// Unset, the version is whatever EKS defaults to on apply day.
		"aws-eks-unsupported-version":    awsNetU,
		"aws-eks-public-endpoint":        awsNetU,
		"aws-eks-auth-configmap-only":    awsNetU,
		"aws-eks-audit-logging-disabled": awsNetU,
	})
}

func TestPosture_AWSLambdaFunction(t *testing.T) {
	awsNetRequire(t, `
resource "aws_lambda_function" "f" {
  function_name = "f"
  runtime       = "python3.7"
}
resource "aws_lambda_function_url" "u" {
  function_name      = aws_lambda_function.f.function_name
  authorization_type = "NONE"
}`, "aws_lambda_function.f", map[string]Outcome{
		"aws-lambda-deprecated-runtime":       awsNetV,
		"aws-lambda-no-vpc":                   awsNetV,
		"aws-lambda-function-url-no-iam-auth": awsNetV,
		"aws-lambda-public-access":            awsNetU,
	})
	awsNetRequire(t, `
resource "aws_lambda_function" "f" {
  function_name = "f"
  runtime       = "python3.13"
}
resource "aws_lambda_function_url" "u" {
  function_name      = "f"
  authorization_type = "AWS_IAM"
}`, "aws_lambda_function.f", map[string]Outcome{
		"aws-lambda-deprecated-runtime":       awsNetC,
		"aws-lambda-function-url-no-iam-auth": awsNetC,
	})
	awsNetRequire(t, `
resource "aws_lambda_function" "f" {
  function_name = "f"
  package_type  = "Image"
  vpc_config {
    subnet_ids         = ["subnet-1"]
    security_group_ids = ["sg-1"]
  }
}`, "aws_lambda_function.f", map[string]Outcome{
		"aws-lambda-deprecated-runtime":       awsNetC,
		"aws-lambda-function-url-no-iam-auth": awsNetC, // no URL declared
		"aws-lambda-no-vpc":                   awsNetU, // the VPC follows from the subnets after apply
		"aws-lambda-single-az":                awsNetU,
	})
	awsNetRequire(t, `
variable "runtime" {}
variable "fn" {}
resource "aws_lambda_function" "f" {
  function_name = "f"
  runtime       = var.runtime
}
resource "aws_lambda_function_url" "u" {
  function_name      = var.fn
  authorization_type = "NONE"
}`, "aws_lambda_function.f", map[string]Outcome{
		"aws-lambda-deprecated-runtime":       awsNetU,
		"aws-lambda-function-url-no-iam-auth": awsNetU,
	})
}
