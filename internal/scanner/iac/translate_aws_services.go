package iac

import (
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// awsServicesTranslators: KMS, SQS and ECR (internal/collect/aws/services.go),
// CloudTrail (cloudtrail.go, cloudtrail_bucket.go), OpenSearch
// (opensearch.go) and Secrets Manager (secrets.go).
var awsServicesTranslators = map[string]translator{
	"aws_kms_key":               {provider: asset.ProviderAWS, assetType: "kms_key", build: kmsKey},
	"aws_cloudtrail":            {provider: asset.ProviderAWS, assetType: "aws_cloudtrail", build: cloudTrail},
	"aws_opensearch_domain":     {provider: asset.ProviderAWS, assetType: "opensearch_domain", build: openSearchDomain},
	"aws_elasticsearch_domain":  {provider: asset.ProviderAWS, assetType: "opensearch_domain", build: openSearchDomain},
	"aws_secretsmanager_secret": {provider: asset.ProviderAWS, assetType: "secretsmanager_secret", build: secretsManagerSecret},
	"aws_sqs_queue":             {provider: asset.ProviderAWS, assetType: "sqs_queue", build: sqsQueue},
	"aws_ecr_repository":        {provider: asset.ProviderAWS, assetType: "ecr_repository", build: ecrRepository},
}

// kmsKey projects a customer-managed aws_kms_key with the provider defaults:
// enabled, key spec SYMMETRIC_DEFAULT, KMS-generated material (origin
// AWS_KMS; imported material is aws_kms_external_key), single-Region, no
// custom key store, rotation off. A multi-Region aws_kms_key is a primary;
// replicas are aws_kms_replica_key. The key policy's exposure is graded on
// the document AWS stores, so public_access stays absent.
func kmsKey(r Resource, _ *Index) (translation, bool) {
	m := meta{"key_manager": "CUSTOMER", "key_origin": "AWS_KMS"}
	if enabled, ok := r.Bool("is_enabled", true); ok {
		m["key_state"] = "Disabled"
		if enabled {
			m["key_state"] = "Enabled"
		}
	}
	if spec, ok := r.Str("customer_master_key_spec", "SYMMETRIC_DEFAULT", true); ok {
		m["key_spec"] = spec
	}
	if store, ok := r.Str("custom_key_store_id", "", true); ok {
		m["custom_key_store_id"] = store
	}
	if multi, ok := r.Bool("multi_region", false); ok {
		m["multi_region_key_type"] = ""
		if multi {
			m["multi_region_key_type"] = "PRIMARY"
		}
	}
	rot, ok := r.Bool("enable_key_rotation", false)
	m.boolean("rotation_enabled", rot, ok)
	return translation{Meta: m, Tags: knownTags(r)}, true
}

// cloudTrail projects an aws_cloudtrail with the provider defaults: logging
// on, single-Region, not an organization trail, no log file validation, no
// CloudWatch Logs delivery and no KMS key. The delivery bucket's logging and
// MFA delete come from the bucket's own declaration when this repository
// declares it.
func cloudTrail(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	m.awsDataBools(r.Body, []awsDataBoolDefault{
		{"enable_logging", "is_logging", true},
		{"is_multi_region_trail", "multi_region", false},
		{"is_organization_trail", "is_organization", false},
		{"enable_log_file_validation", "log_file_validation", false},
	})
	if v, ok := r.Str("cloud_watch_logs_group_arn", "", true); ok {
		m["cloudwatch_log_group"] = v
	}
	if v, ok := r.Str("kms_key_id", "", true); ok {
		m["kms_key_id"] = v
	}
	if v, ok := r.Str("s3_bucket_name", "", false); ok {
		m["s3_bucket"] = v
	}
	if bucket, ok := awsDataReferencedBucket(r, ix); ok {
		if built, ok := s3Bucket(bucket, ix); ok {
			if v, ok := built.Meta["logging"]; ok {
				m["s3_bucket_logging"] = v
			}
			if v, ok := built.Meta["mfa_delete"]; ok {
				m["s3_bucket_mfa_delete"] = v
			}
		}
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// awsDataReferencedBucket finds the aws_s3_bucket a trail delivers to, by
// reference in the trail's module or by its literal name.
func awsDataReferencedBucket(r Resource, ix *Index) (Resource, bool) {
	ref, hasRef := r.Refs["s3_bucket_name"]
	literal, hasLiteral := r.Str("s3_bucket_name", "", false)
	var found []Resource
	for _, b := range ix.byType["aws_s3_bucket"] {
		switch {
		case hasRef && b.Module == r.Module && b.Address == ref:
			found = append(found, b)
		case hasLiteral && name(b, "bucket") == literal:
			found = append(found, b)
		}
	}
	if len(found) != 1 {
		return Resource{}, false
	}
	return found[0], true
}

// openSearchLogTypes maps the collector's log keys onto the log_type a
// log_publishing_options block names.
var openSearchLogTypes = map[string]string{
	"error_logs_enabled":       "ES_APPLICATION_LOGS",
	"audit_logs_enabled":       "AUDIT_LOGS",
	"search_slow_logs_enabled": "SEARCH_SLOW_LOGS",
	"index_slow_logs_enabled":  "INDEX_SLOW_LOGS",
}

// openSearchDomain projects an aws_opensearch_domain or the older
// aws_elasticsearch_domain. Omitted blocks read as the collector reads the
// API's omissions: no vpc_options is a public endpoint, no log publishing
// entry is a log type not published, no advanced_security_options is
// fine-grained access control off, and no cluster_config is one data node,
// no zone awareness and no dedicated masters. Encryption and the HTTPS
// endpoint options have no default the provider documents for every engine
// version, so only a block that sets them is read.
func openSearchDomain(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	versionAttr := "engine_version"
	if r.Type == "aws_elasticsearch_domain" {
		versionAttr = "elasticsearch_version"
	}
	if v, ok := r.Str(versionAttr, "", false); ok {
		if r.Type == "aws_elasticsearch_domain" && !strings.HasPrefix(v, "OpenSearch_") {
			v = "Elasticsearch_" + v
		}
		m["engine_version"] = v
		switch {
		case strings.HasPrefix(v, "Elasticsearch_"):
			m["engine"] = "Elasticsearch"
		case strings.HasPrefix(v, "OpenSearch_"):
			m["engine"] = "OpenSearch"
		}
	}
	if blocks, ok := r.BlocksOf("vpc_options"); ok {
		switch len(blocks) {
		case 0:
			m["in_vpc"] = "false"
		case 1:
			if ids, ok := awsDataStringList(blocks[0].Body, "subnet_ids"); ok {
				m.boolean("in_vpc", len(ids) > 0, true)
			}
		}
	}
	awsDataEnabledBlock(m, r.Body, "encrypt_at_rest", "encryption_at_rest")
	awsDataEnabledBlock(m, r.Body, "node_to_node_encryption", "node_to_node_encryption")
	if blocks, ok := r.BlocksOf("domain_endpoint_options"); ok && len(blocks) == 1 {
		if https, ok := blocks[0].BoolNoDefault("enforce_https"); ok {
			m.boolean("enforce_https", https, true)
		}
		if p, ok := blocks[0].Str("tls_security_policy", "", false); ok {
			m["tls_security_policy"] = p
		}
	}
	if logs, ok := r.BlocksOf("log_publishing_options"); ok {
		published, known := map[string]bool{}, true
		for _, l := range logs {
			typ, ok := l.Str("log_type", "", false)
			enabled, enabledOK := l.Bool("enabled", true)
			if !ok || !enabledOK {
				known = false
				continue
			}
			published[typ] = published[typ] || enabled
		}
		if known {
			for key, typ := range openSearchLogTypes {
				m.boolean(key, published[typ], true)
			}
		}
	}
	if blocks, ok := r.BlocksOf("cluster_config"); ok && len(blocks) <= 1 {
		var c Body
		if len(blocks) == 1 {
			c = blocks[0].Body
		}
		n, ok := c.Num("instance_count", 1, true)
		m.num("instance_count", n, ok)
		zone, ok := c.Bool("zone_awareness_enabled", false)
		m.boolean("zone_awareness", zone, ok)
		master, ok := c.Bool("dedicated_master_enabled", false)
		m.boolean("dedicated_master_enabled", master, ok)
		count, ok := c.Num("dedicated_master_count", 0, true)
		m.num("dedicated_master_count", count, ok)
	}
	if blocks, ok := r.BlocksOf("advanced_security_options"); ok && len(blocks) <= 1 {
		fgac, known := false, true
		if len(blocks) == 1 {
			fgac, known = blocks[0].Bool("enabled", false)
		}
		m.boolean("fine_grained_access_control", fgac, known)
	}
	return translation{Meta: m, Name: name(r, "domain_name"), Tags: knownTags(r)}, true
}

// awsDataEnabledBlock reads a single `block { enabled = … }` option that is
// written only when set.
func awsDataEnabledBlock(m meta, b Body, block, key string) {
	blocks, ok := b.BlocksOf(block)
	if !ok || len(blocks) != 1 {
		return
	}
	if v, ok := blocks[0].BoolNoDefault("enabled"); ok {
		m.boolean(key, v, true)
	}
}

// secretsManagerSecret projects an aws_secretsmanager_secret: rotation is on
// when an aws_secretsmanager_secret_rotation in this repository targets it.
// Rotation dates, access dates and the resource policy's exposure are known
// only once the secret exists.
func secretsManagerSecret(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	rotations, uncertain := ix.Attached(r, "aws_secretsmanager_secret_rotation", "secret_id", "name")
	if !uncertain {
		m.boolean("rotation_enabled", len(rotations) > 0, true)
	}
	if len(rotations) == 1 {
		if rules, ok := rotations[0].BlocksOf("rotation_rules"); ok && len(rules) == 1 {
			if days, ok := rules[0].Num("automatically_after_days", 0, false); ok {
				m["rotation_interval_days"] = strconv.FormatInt(days, 10)
			}
		}
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// sqsQueue projects an aws_sqs_queue. sse is "kms" with a KMS key, "sqs" or
// "none" when sqs_managed_sse_enabled says so; unset, the provider leaves the
// choice to AWS, so it is unknown. A queue with no declared policy has none,
// which the collector grades as not public.
func sqsQueue(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	_, kmsPresence := r.Get("kms_master_key_id")
	switch kmsPresence {
	case Known, Unresolved:
		m["sse"] = "kms"
	default:
		if managed, ok := r.BoolNoDefault("sqs_managed_sse_enabled"); ok {
			m["sse"] = "none"
			if managed {
				m["sse"] = "sqs"
			}
		}
	}
	if awsDataNoPolicy(r, ix, "aws_sqs_queue_policy", "queue_url") {
		m["public_access"] = asset.PublicAccessNone
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// awsDataNoPolicy reports that the resource certainly has no resource
// policy: no inline policy attribute, and every policy resource of
// policyType in the repository targets some other declared resource by
// reference. One that names its target by a literal or an unresolved value
// may be this resource's.
func awsDataNoPolicy(r Resource, ix *Index, policyType, attr string) bool {
	if _, p := r.Get("policy"); p != Unset {
		return false
	}
	for _, c := range ix.byType[policyType] {
		ref, ok := c.Refs[attr]
		if !ok || (c.Module == r.Module && ref == r.Address) {
			return false
		}
	}
	return true
}

// ecrRepository projects an aws_ecr_repository with the provider defaults:
// MUTABLE tags and no scan on push. The registry-level scanning rules are the
// region's, not the repository's, and stay absent.
func ecrRepository(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	if v, ok := r.Str("image_tag_mutability", "MUTABLE", true); ok {
		m["tag_mutability"] = v
	}
	if blocks, ok := r.BlocksOf("image_scanning_configuration"); ok && len(blocks) <= 1 {
		scan, known := false, true
		if len(blocks) == 1 {
			scan, known = blocks[0].Bool("scan_on_push", false)
		}
		m.boolean("scan_on_push", scan, known)
	}
	if policies, uncertain := ix.Attached(r, "aws_ecr_lifecycle_policy", "repository", "name"); !uncertain {
		m.boolean("lifecycle_policy", len(policies) > 0, true)
	}
	if awsDataNoPolicy(r, ix, "aws_ecr_repository_policy", "repository") {
		m["public_access"] = asset.PublicAccessNone
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}
