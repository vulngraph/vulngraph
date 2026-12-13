package iac

import (
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// CloudFormation front-end: a template (YAML or JSON, which a CDK synth also
// emits) is projected onto the Terraform-shaped Resource model, so the same
// translators and live checks judge it. Only the types below are read; every
// other resource is left out, and a property the projection does not model
// is marked unknown rather than read as the default. An intrinsic function
// (Ref, Fn::*, !Sub …) is an unknown value.

// IsCloudFormation reports whether content is a CloudFormation template: a
// top-level Resources map holding at least one AWS:: or Custom:: type.
func IsCloudFormation(content string) bool {
	_, ok := parseCFNDoc(content)
	return ok
}

// cfnNode is a decoded template value: a scalar, a map, a sequence, or an
// intrinsic whose value is not known before deploy.
type cfnNode struct {
	kind  string // "scalar" | "map" | "seq" | "unknown"
	value Value  // the scalar, when kind is "scalar"
	m     map[string]*cfnNode
	s     []*cfnNode
}

func (n *cfnNode) get(key string) *cfnNode {
	if n == nil || n.kind != "map" {
		return nil
	}
	return n.m[key]
}

const maxCFNDepth = 40

func parseCFNDoc(content string) (*cfnNode, bool) {
	if !strings.Contains(content, "Resources") {
		return nil, false
	}
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(content), &root); err != nil || len(root.Content) == 0 {
		return nil, false
	}
	doc := cfnFromYAML(root.Content[0], 0)
	res := doc.get("Resources")
	if res == nil || res.kind != "map" {
		return nil, false
	}
	for _, r := range res.m {
		if t := r.get("Type"); t != nil && t.kind == "scalar" &&
			(strings.HasPrefix(t.value.Str, "AWS::") || strings.HasPrefix(t.value.Str, "Custom::")) {
			return doc, true
		}
	}
	return nil, false
}

func cfnFromYAML(n *yaml.Node, depth int) *cfnNode {
	unknown := &cfnNode{kind: "unknown"}
	if depth > maxCFNDepth {
		return unknown
	}
	if n.Kind == yaml.AliasNode {
		return cfnFromYAML(n.Alias, depth+1)
	}
	// A short-form intrinsic (!Ref, !GetAtt, !Sub …) carries a custom tag.
	if strings.HasPrefix(n.Tag, "!") && !strings.HasPrefix(n.Tag, "!!") {
		return unknown
	}
	switch n.Kind {
	case yaml.MappingNode:
		out := &cfnNode{kind: "map", m: map[string]*cfnNode{}}
		for i := 0; i+1 < len(n.Content); i += 2 {
			out.m[n.Content[i].Value] = cfnFromYAML(n.Content[i+1], depth+1)
		}
		if len(out.m) == 1 {
			for k := range out.m {
				if k == "Ref" || strings.HasPrefix(k, "Fn::") {
					return unknown
				}
			}
		}
		return out
	case yaml.SequenceNode:
		out := &cfnNode{kind: "seq"}
		for _, c := range n.Content {
			out.s = append(out.s, cfnFromYAML(c, depth+1))
		}
		return out
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!bool":
			return &cfnNode{kind: "scalar", value: Value{Kind: "bool", Bool: n.Value == "true"}}
		case "!!int":
			if v, err := strconv.ParseInt(n.Value, 10, 64); err == nil {
				return &cfnNode{kind: "scalar", value: Value{Kind: "number", Num: v}}
			}
		}
		return &cfnNode{kind: "scalar", value: Value{Kind: "string", Str: n.Value}}
	}
	return unknown
}

// ParseCloudFormation projects the template's modelled resources onto the
// Resource model. ok is false when content is not a template.
func ParseCloudFormation(file, content string) ([]Resource, bool) {
	doc, ok := parseCFNDoc(content)
	if !ok {
		return nil, false
	}
	res := doc.get("Resources")
	ids := make([]string, 0, len(res.m))
	hasSGRule := false
	for id, r := range res.m {
		ids = append(ids, id)
		if t := r.get("Type"); t != nil && (t.value.Str == "AWS::EC2::SecurityGroupIngress" || t.value.Str == "AWS::EC2::SecurityGroupEgress") {
			hasSGRule = true
		}
	}
	sort.Strings(ids)
	var out []Resource
	for _, id := range ids {
		r := res.m[id]
		t := r.get("Type")
		if t == nil || t.kind != "scalar" {
			continue
		}
		props := r.get("Properties")
		if props == nil {
			props = &cfnNode{kind: "map", m: map[string]*cfnNode{}}
		}
		base := Resource{Mode: "resource", Name: id, Module: ".", File: file, Body: newBody()}
		switch t.value.Str {
		case "AWS::S3::Bucket":
			out = append(out, cfnS3Bucket(base, props)...)
		case "AWS::EC2::SecurityGroup":
			out = append(out, cfnSecurityGroup(base, props, hasSGRule))
		case "AWS::RDS::DBInstance":
			out = append(out, cfnDBInstance(base, props))
		}
	}
	return out, true
}

func newBody() Body {
	return Body{Attrs: map[string]Value{}, Unknown: map[string]bool{}, Refs: map[string]string{}, Dynamic: map[string]bool{}}
}

// setProp copies a property onto attr: a scalar becomes the value, an
// intrinsic or structure becomes unknown, and an absent property stays unset.
func setProp(b *Body, attr string, props *cfnNode, prop string) {
	p := props.get(prop)
	switch {
	case p == nil:
	case p.kind == "scalar":
		b.Attrs[attr] = p.value
	default:
		b.Unknown[attr] = true
	}
}

// setPropOrUnknown is setProp for a property whose absence does not mean the
// provider default: unset becomes unknown too.
func setPropOrUnknown(b *Body, attr string, props *cfnNode, prop string) {
	if props.get(prop) == nil {
		b.Unknown[attr] = true
		return
	}
	setProp(b, attr, props, prop)
}

var cfnCannedACL = map[string]string{
	"Private": "private", "PublicRead": "public-read", "PublicReadWrite": "public-read-write",
	"AuthenticatedRead": "authenticated-read", "AwsExecRead": "aws-exec-read",
	"BucketOwnerRead": "bucket-owner-read", "BucketOwnerFullControl": "bucket-owner-full-control",
	"LogDeliveryWrite": "log-delivery-write",
}

func cfnS3Bucket(base Resource, props *cfnNode) []Resource {
	base.Type, base.Address = "aws_s3_bucket", "aws_s3_bucket."+base.Name
	b := &base.Body
	setProp(b, "bucket", props, "BucketName")
	if acl := props.get("AccessControl"); acl != nil {
		if acl.kind == "scalar" && cfnCannedACL[acl.value.Str] != "" {
			b.Attrs["acl"] = Value{Kind: "string", Str: cfnCannedACL[acl.value.Str]}
		} else {
			b.Unknown["acl"] = true
		}
	}
	out := []Resource{base}

	if pab := props.get("PublicAccessBlockConfiguration"); pab != nil {
		r := Resource{Mode: "resource", Type: "aws_s3_bucket_public_access_block", Name: base.Name, Module: ".", File: base.File, Body: newBody()}
		r.Address = r.Type + "." + r.Name
		r.Refs["bucket"] = base.Address
		for prop, attr := range map[string]string{"BlockPublicAcls": "block_public_acls", "BlockPublicPolicy": "block_public_policy",
			"IgnorePublicAcls": "ignore_public_acls", "RestrictPublicBuckets": "restrict_public_buckets"} {
			setProp(&r.Body, attr, pab, prop)
		}
		out = append(out, r)
	}

	// The bucket is written back through out[0] because append copied it.
	b = &out[0].Body
	if enc := props.get("BucketEncryption"); enc != nil {
		b.Blocks = append(b.Blocks, cfnEncryptionBlock(enc))
	}
	if v := props.get("VersioningConfiguration"); v != nil {
		status := v.get("Status")
		switch {
		case status != nil && status.kind == "scalar" && status.value.Str == "Enabled":
			b.Blocks = append(b.Blocks, Block{Type: "versioning", Body: Body{Attrs: map[string]Value{"enabled": {Kind: "bool", Bool: true}}}})
		default:
			b.Dynamic["versioning"] = true // Suspended is not expressible in the legacy block
		}
	}
	if props.get("LoggingConfiguration") != nil {
		b.Blocks = append(b.Blocks, Block{Type: "logging", Body: newBody()})
	}
	if props.get("WebsiteConfiguration") != nil {
		b.Blocks = append(b.Blocks, Block{Type: "website", Body: newBody()})
	}
	if props.get("LifecycleConfiguration") != nil {
		b.Dynamic["lifecycle_rule"] = true
	}
	if props.get("AccessControl") == nil && props.get("OwnershipControls") != nil {
		b.Unknown["acl"] = true
	}
	return out
}

func cfnEncryptionBlock(enc *cfnNode) Block {
	rules := enc.get("ServerSideEncryptionConfiguration")
	blk := Block{Type: "server_side_encryption_configuration", Body: newBody()}
	if rules == nil || rules.kind != "seq" || len(rules.s) != 1 {
		blk.Dynamic["rule"] = true
		return blk
	}
	rule := Block{Type: "rule", Body: newBody()}
	def := Block{Type: "apply_server_side_encryption_by_default", Body: newBody()}
	setProp(&def.Body, "sse_algorithm", rules.s[0].get("ServerSideEncryptionByDefault"), "SSEAlgorithm")
	if rules.s[0].get("ServerSideEncryptionByDefault") == nil {
		def.Unknown["sse_algorithm"] = true
	}
	rule.Blocks = append(rule.Blocks, def)
	blk.Blocks = append(blk.Blocks, rule)
	return blk
}

func cfnSecurityGroup(base Resource, props *cfnNode, hasSeparateRules bool) Resource {
	base.Type, base.Address = "aws_security_group", "aws_security_group."+base.Name
	b := &base.Body
	setProp(b, "name", props, "GroupName")
	b.Dynamic["tags"] = false
	cfnSGRules(b, "ingress", props.get("SecurityGroupIngress"), hasSeparateRules)
	// CloudFormation leaves the default allow-all egress when none is given;
	// Terraform's blocks replace it, so an absent list says nothing here.
	cfnSGRules(b, "egress", props.get("SecurityGroupEgress"), props.get("SecurityGroupEgress") == nil)
	return base
}

func cfnSGRules(b *Body, dir string, list *cfnNode, unknown bool) {
	if unknown || (list != nil && list.kind != "seq") {
		b.Dynamic[dir] = true
		return
	}
	if list == nil {
		return
	}
	for _, item := range list.s {
		blk := Block{Type: dir, Body: newBody()}
		if item.kind != "map" {
			b.Dynamic[dir] = true
			return
		}
		setProp(&blk.Body, "protocol", item, "IpProtocol")
		setProp(&blk.Body, "from_port", item, "FromPort")
		setProp(&blk.Body, "to_port", item, "ToPort")
		for prop, attr := range map[string]string{"CidrIp": "cidr_blocks", "CidrIpv6": "ipv6_cidr_blocks",
			"SourceSecurityGroupId": "security_groups", "SourcePrefixListId": "prefix_list_ids"} {
			p := item.get(prop)
			switch {
			case p == nil:
			case p.kind == "scalar":
				blk.Attrs[attr] = Value{Kind: "list", List: []string{p.value.Str}, Items: []Value{p.value}}
			default:
				blk.Unknown[attr] = true
			}
		}
		if item.get("DestinationSecurityGroupId") != nil || item.get("SourceSecurityGroupName") != nil ||
			item.get("DestinationPrefixListId") != nil {
			blk.Unknown["security_groups"] = true
		}
		b.Blocks = append(b.Blocks, blk)
	}
}

func cfnDBInstance(base Resource, props *cfnNode) Resource {
	base.Type, base.Address = "aws_db_instance", "aws_db_instance."+base.Name
	b := &base.Body
	// PubliclyAccessible defaults by the subnet group's VPC, not to false.
	setPropOrUnknown(b, "publicly_accessible", props, "PubliclyAccessible")
	for prop, attr := range map[string]string{
		"StorageEncrypted": "storage_encrypted", "MultiAZ": "multi_az", "DeletionProtection": "deletion_protection",
		"EnableIAMDatabaseAuthentication": "iam_database_authentication_enabled", "AutoMinorVersionUpgrade": "auto_minor_version_upgrade",
		"CopyTagsToSnapshot": "copy_tags_to_snapshot", "Engine": "engine", "EngineVersion": "engine_version",
		"BackupRetentionPeriod": "backup_retention_period", "MasterUsername": "username", "Port": "port",
	} {
		setProp(b, attr, props, prop)
	}
	for _, p := range []string{"DBSnapshotIdentifier", "SourceDBInstanceIdentifier", "RestoreTime"} {
		if props.get(p) != nil {
			b.Unknown["storage_encrypted"] = true
		}
	}
	return base
}
