package iac

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// awsNetTranslators: security groups (internal/collect/aws/secgroups.go) and
// the compute and edge resources in translate_aws_compute.go.
var awsNetTranslators = map[string]translator{
	"aws_security_group": {provider: asset.ProviderAWS, assetType: "security_group",
		structural: []string{"aws-sg-launch-wizard"}, opaque: awsNetSGOpaque, build: awsNetSecurityGroup},
	"aws_default_security_group": {provider: asset.ProviderAWS, assetType: "security_group",
		structural: []string{"aws-sg-launch-wizard"}, opaque: awsNetSGOpaque, build: awsNetDefaultSecurityGroup},
	// A public IP and a launch time exist only once the instance runs.
	"aws_instance": {provider: asset.ProviderAWS, assetType: "ec2_instance", build: awsNetInstance,
		neverClean: []string{"aws-ec2-internet-facing-with-instance-profile", "aws-ec2-instance-too-old"}},
	"aws_launch_template": {provider: asset.ProviderAWS, assetType: "launch_template", build: awsNetLaunchTemplate},
	"aws_lb":              {provider: asset.ProviderAWS, assetType: "load_balancer", build: awsNetLoadBalancer},
	"aws_alb":             {provider: asset.ProviderAWS, assetType: "load_balancer", build: awsNetLoadBalancer},
	"aws_eks_cluster":     {provider: asset.ProviderAWS, assetType: "eks_cluster", build: awsNetEKSCluster},
	"aws_lambda_function": {provider: asset.ProviderAWS, assetType: "lambda_function", build: awsNetLambdaFunction},
}

// awsNetSGOpaque are the security group keys whose value is a JSON rule list.
var awsNetSGOpaque = []string{"ingress", "egress"}

// awsNetSGRule is the collector's sgIngressRule JSON shape: one IpPermission,
// the (protocol, from, to) group AWS merges every source of into.
type awsNetSGRule struct {
	Protocol    string   `json:"protocol"`
	FromPort    int32    `json:"from_port"`
	ToPort      int32    `json:"to_port"`
	CIDRs       []string `json:"cidrs,omitempty"`
	SGRefs      []string `json:"sg_refs,omitempty"`
	PrefixLists []string `json:"prefix_lists,omitempty"`
}

// awsNetRuleSet accumulates one direction's permissions, merged the way
// DescribeSecurityGroups reports them. known turns false on anything the
// configuration does not settle; the direction's keys are then left out.
type awsNetRuleSet struct {
	perms []awsNetSGRule
	known bool
}

func (s *awsNetRuleSet) add(protocol string, from, to int32, cidrs, sgRefs, prefixLists []string) {
	for i := range s.perms {
		p := &s.perms[i]
		if p.Protocol == protocol && p.FromPort == from && p.ToPort == to {
			p.CIDRs = append(p.CIDRs, cidrs...)
			p.SGRefs = append(p.SGRefs, sgRefs...)
			p.PrefixLists = append(p.PrefixLists, prefixLists...)
			return
		}
	}
	s.perms = append(s.perms, awsNetSGRule{Protocol: protocol, FromPort: from, ToPort: to, CIDRs: cidrs, SGRefs: sgRefs, PrefixLists: prefixLists})
}

// write stores the direction as the collector does: the JSON under key
// ("[]" for none) and the permission count under countKey.
func (s *awsNetRuleSet) write(m meta, key, countKey string) {
	if !s.known {
		return
	}
	m[countKey] = strconv.Itoa(len(s.perms))
	if len(s.perms) == 0 {
		m[key] = "[]"
		return
	}
	b, err := json.Marshal(s.perms)
	if err != nil {
		return
	}
	m[key] = string(b)
}

// awsNetProtocol normalises a Terraform protocol to the form the EC2 API
// returns: names for tcp/udp/icmp/icmpv6, "-1" for all. ok is false for a
// value that is not known.
func awsNetProtocol(b awsNetFields) (string, bool) {
	p, ok := b.str("protocol")
	if !ok {
		return "", false
	}
	switch strings.ToLower(p) {
	case "-1", "all":
		return "-1", true
	case "tcp", "6":
		return "tcp", true
	case "udp", "17":
		return "udp", true
	case "icmp", "1":
		return "icmp", true
	case "icmpv6", "58":
		return "icmpv6", true
	}
	return strings.ToLower(p), true
}

// awsNetFields reads one rule's attributes, from a block, a map element of an
// attribute-form list, or a standalone rule resource, under the names
// Terraform uses for that form.
type awsNetFields struct {
	body  Body
	names map[string]string // canonical name → attribute name
}

func (f awsNetFields) attr(name string) string {
	if n, ok := f.names[name]; ok {
		return n
	}
	return name
}

func (f awsNetFields) str(name string) (string, bool) {
	return f.body.Str(f.attr(name), "", false)
}

// list returns a string list attribute; unset is an empty list.
func (f awsNetFields) list(name string) ([]string, bool) {
	v, p := f.body.Get(f.attr(name))
	switch p {
	case Unset:
		return nil, true
	case Known:
		if v.Kind == "list" && len(v.List) == len(v.Items) {
			return append([]string(nil), v.List...), true
		}
		if v.Kind == "string" {
			if v.Str == "" {
				return nil, true
			}
			return []string{v.Str}, true
		}
	}
	return nil, false
}

func (f awsNetFields) port(name string) (int32, bool) {
	n, ok := f.body.Num(f.attr(name), 0, false)
	if !ok || n < math.MinInt32 || n > math.MaxInt32 {
		return 0, false
	}
	return int32(n), true
}

// rule adds one rule to s. A rule with protocol -1 carries no ports, as the
// API reports it.
func (s *awsNetRuleSet) rule(f awsNetFields) {
	proto, ok := awsNetProtocol(f)
	if !ok {
		s.known = false
		return
	}
	var from, to int32
	if proto != "-1" {
		var okFrom, okTo bool
		from, okFrom = f.port("from_port")
		to, okTo = f.port("to_port")
		if !okFrom || !okTo {
			s.known = false
			return
		}
	}
	var cidrs, refs, pls []string
	for _, name := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
		l, ok := f.list(name)
		if !ok {
			s.known = false
			return
		}
		cidrs = append(cidrs, l...)
	}
	pls, ok = f.list("prefix_list_ids")
	if !ok {
		s.known = false
		return
	}
	// Referenced groups are recorded only when their ID is a literal: a
	// group created in the same apply has no ID yet. Sources other than
	// CIDRs never make a rule world-open, so the rule stays known.
	refs, _ = f.list("security_groups")
	s.add(proto, from, to, cidrs, refs, pls)
}

// awsNetInline reads a group's inline rules of one direction, in block or
// attribute form.
func awsNetInline(r Resource, dir string, s *awsNetRuleSet) {
	switch v, p := r.Get(dir); p {
	case Unresolved:
		s.known = false
		return
	case Known:
		if v.Kind != "list" {
			s.known = false
			return
		}
		for _, item := range v.Items {
			if item.Kind != "map" {
				s.known = false
				return
			}
			s.rule(awsNetFields{body: Body{Attrs: item.Map}})
		}
	}
	blocks, ok := r.BlocksOf(dir)
	if !ok {
		s.known = false
		return
	}
	for _, b := range blocks {
		s.rule(awsNetFields{body: b.Body})
	}
}

// awsNetVPCRuleFields maps the canonical rule names onto
// aws_vpc_security_group_{ingress,egress}_rule's attributes.
var awsNetVPCRuleFields = map[string]string{
	"protocol": "ip_protocol", "cidr_blocks": "cidr_ipv4", "ipv6_cidr_blocks": "cidr_ipv6",
	"prefix_list_ids": "prefix_list_id", "security_groups": "referenced_security_group_id",
}

// awsNetGroupRules builds both directions of a group: its inline rules and
// every separate rule resource that names it. A separate rule whose target
// group is not known could belong to this group, so both directions become
// unknown.
func awsNetGroupRules(r Resource, ix *Index) (in, out awsNetRuleSet) {
	in.known, out.known = true, true
	awsNetInline(r, "ingress", &in)
	awsNetInline(r, "egress", &out)

	rules, uncertain := ix.Attached(r, "aws_security_group_rule", "security_group_id", "")
	vpcIn, uncertainIn := ix.Attached(r, "aws_vpc_security_group_ingress_rule", "security_group_id", "")
	vpcOut, uncertainOut := ix.Attached(r, "aws_vpc_security_group_egress_rule", "security_group_id", "")
	if uncertain {
		in.known, out.known = false, false
	}
	if uncertainIn {
		in.known = false
	}
	if uncertainOut {
		out.known = false
	}
	for _, rule := range rules {
		f := awsNetFields{body: rule.Body, names: map[string]string{"security_groups": "source_security_group_id"}}
		switch t, _ := rule.Str("type", "", false); t {
		case "ingress":
			in.rule(f)
		case "egress":
			out.rule(f)
		default:
			in.known, out.known = false, false
		}
	}
	for _, rule := range vpcIn {
		in.rule(awsNetFields{body: rule.Body, names: awsNetVPCRuleFields})
	}
	for _, rule := range vpcOut {
		out.rule(awsNetFields{body: rule.Body, names: awsNetVPCRuleFields})
	}
	return in, out
}

// awsNetSecurityGroup: Terraform revokes the allow-all egress rule AWS adds
// to a new group, so a group's rules are exactly the inline rules plus the
// separate rule resources attached to it. The name is the declared name,
// the name_prefix the generated one starts with, or Terraform's
// "terraform-" prefix.
func awsNetSecurityGroup(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	in, out := awsNetGroupRules(r, ix)
	in.write(m, "ingress", "ingress_rules")
	out.write(m, "egress", "egress_rules")
	nm, ok := r.Str("name", "", false)
	if !ok {
		nm, ok = r.Str("name_prefix", "terraform-", true)
	}
	if !ok {
		nm = ""
	}
	d, ok := r.Str("description", "Managed by Terraform", true)
	m.str("description", d, ok)
	return translation{Meta: m, Name: nm, Tags: knownTags(r)}, true
}

// awsNetDefaultSecurityGroup: aws_default_security_group adopts the VPC's
// default group and replaces its rules with the declared ones.
func awsNetDefaultSecurityGroup(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	in, out := awsNetGroupRules(r, ix)
	in.write(m, "ingress", "ingress_rules")
	out.write(m, "egress", "egress_rules")
	return translation{Meta: m, Name: "default", Tags: knownTags(r)}, true
}
