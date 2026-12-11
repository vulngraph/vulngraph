package iac

import (
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// awsStorageTranslators: S3 buckets (internal/collect/aws/s3.go).
var awsStorageTranslators = map[string]translator{
	"aws_s3_bucket": {provider: asset.ProviderAWS, assetType: "s3_bucket", build: s3Bucket},
}

// The split resources that configure a bucket since AWS provider v4. Each
// attaches through its `bucket` attribute, by reference or by the bucket's
// literal name.
const (
	s3PublicAccessBlock = "aws_s3_bucket_public_access_block"
	s3ACL               = "aws_s3_bucket_acl"
	s3Encryption        = "aws_s3_bucket_server_side_encryption_configuration"
	s3Versioning        = "aws_s3_bucket_versioning"
	s3Logging           = "aws_s3_bucket_logging"
	s3Website           = "aws_s3_bucket_website_configuration"
	s3Lifecycle         = "aws_s3_bucket_lifecycle_configuration"
)

// awsDataSplit returns the one resource of childType that configures parent.
// present is false when none does; ok is false when the answer is not known:
// a resource of childType may configure parent without saying so (Attached's
// uncertain), or two do and which one wins is an apply-order accident.
func awsDataSplit(parent Resource, ix *Index, childType, attr, key string) (child Resource, present, ok bool) {
	children, uncertain := ix.Attached(parent, childType, attr, key)
	switch {
	case uncertain || len(children) > 1:
		return Resource{}, false, false
	case len(children) == 1:
		return children[0], true, true
	}
	return Resource{}, false, true
}

// s3Bucket projects a bucket and its split resources onto the keys the S3
// collector writes. Exposure keys (public, public_access, public_read,
// public_write, bpa_all_enabled) combine the account's Block Public Access
// and the bucket policy status AWS computes, so they stay absent; so do the
// policy grades, which need the account ID the policy is judged against.
func s3Bucket(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	split := func(childType string) (Resource, bool, bool) {
		return awsDataSplit(r, ix, childType, "bucket", "bucket")
	}

	// bucket_bpa_all_enabled: the bucket's own four flags. A block resource
	// is the only way to set them; without one the bucket's block is
	// whatever AWS applied at creation, which the configuration does not show.
	if pab, present, ok := split(s3PublicAccessBlock); ok && present {
		all, known := true, true
		for _, f := range []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"} {
			v, ok := pab.Bool(f, false)
			known = known && ok
			all = all && v
		}
		m.boolean("bucket_bpa_all_enabled", all, known)
	}

	if n, ok := awsDataS3NonOwnerGrants(r, split); ok {
		m["acl_non_owner_grants"] = strconv.Itoa(n)
	}

	// encryption: every bucket has default encryption since January 2023 —
	// SSE-S3 ("AES256") unless configured otherwise, and it cannot be removed.
	if algo, ok := awsDataS3Encryption(r, split); ok {
		m["encryption"] = algo
	}

	// logging and website: a split resource or the legacy inline block turns
	// each on; with neither, the bucket has none. The collector writes
	// "enabled"/"disabled" for logging and "true"/"" for a website.
	if on, ok := awsDataS3Configured(r, split, s3Logging, "logging"); ok {
		m["logging"] = "disabled"
		if on {
			m["logging"] = "enabled"
		}
	}
	if v, mfa, ok := awsDataS3Versioning(r, split); ok {
		m["versioning"], m["mfa_delete"] = v, mfa
	}

	if on, ok := awsDataS3Configured(r, split, s3Website, "website"); ok {
		m["website"] = ""
		if on {
			m["website"] = "true"
		}
	}

	if n, ok := awsDataS3LifecycleRules(r, split); ok {
		m["lifecycle_rules_enabled"] = strconv.Itoa(n)
	}
	return translation{Meta: m, Name: name(r, "bucket"), Tags: knownTags(r)}, true
}

// awsDataS3CannedGrants is how many grants to someone other than the bucket
// owner each canned ACL creates on a bucket.
var awsDataS3CannedGrants = map[string]int{
	"private":                   0,
	"bucket-owner-read":         0,
	"bucket-owner-full-control": 0,
	"public-read":               1, // AllUsers READ
	"authenticated-read":        1, // AuthenticatedUsers READ
	"aws-exec-read":             1, // EC2 READ
	"public-read-write":         2, // AllUsers READ, WRITE
	"log-delivery-write":        2, // LogDelivery WRITE, READ_ACP
}

// awsDataS3NonOwnerGrants counts the ACL's grants to anyone but the owner. An
// explicit grant list (access_control_policy, grant blocks) names grantees
// whose relation to the owner is unknown, so only a canned ACL — or none, which
// is the owner-only "private" ACL every bucket starts with — is counted.
func awsDataS3NonOwnerGrants(r Resource, split func(string) (Resource, bool, bool)) (int, bool) {
	acl, present, ok := split(s3ACL)
	if !ok {
		return 0, false
	}
	body := r.Body
	if present {
		body = acl.Body
	} else if grants, ok := r.BlocksOf("grant"); !ok || len(grants) > 0 {
		return 0, false
	}
	if blocks, ok := body.BlocksOf("access_control_policy"); !ok || len(blocks) > 0 {
		return 0, false
	}
	canned, ok := body.Str("acl", "private", true)
	if !ok {
		return 0, false
	}
	n, known := awsDataS3CannedGrants[canned]
	return n, known
}

// awsDataS3Encryption is the bucket's default SSE algorithm.
func awsDataS3Encryption(r Resource, split func(string) (Resource, bool, bool)) (string, bool) {
	cfg, present, ok := split(s3Encryption)
	if !ok {
		return "", false
	}
	body := cfg.Body
	if !present {
		inline, ok := r.BlocksOf("server_side_encryption_configuration")
		if !ok || len(inline) > 1 {
			return "", false
		}
		if len(inline) == 0 {
			return "AES256", true
		}
		body = inline[0].Body
	}
	rules, ok := body.BlocksOf("rule")
	if !ok || len(rules) != 1 {
		return "", false
	}
	def, ok := rules[0].BlocksOf("apply_server_side_encryption_by_default")
	if !ok || len(def) != 1 {
		return "", false
	}
	return def[0].Str("sse_algorithm", "", false)
}

// awsDataS3Versioning is the versioning status and MFA-delete state in the
// collector's spelling ("enabled"/"suspended"/"disabled", "Enabled"/"Disabled").
func awsDataS3Versioning(r Resource, split func(string) (Resource, bool, bool)) (versioning, mfa string, ok bool) {
	cfg, present, ok := split(s3Versioning)
	if !ok {
		return "", "", false
	}
	if present {
		blocks, ok := cfg.BlocksOf("versioning_configuration")
		if !ok || len(blocks) != 1 {
			return "", "", false
		}
		status, ok := blocks[0].Str("status", "", false)
		if !ok {
			return "", "", false
		}
		mfaDelete, ok := blocks[0].Str("mfa_delete", "Disabled", true)
		if !ok {
			return "", "", false
		}
		switch status {
		case "Enabled":
			versioning = "enabled"
		case "Suspended":
			versioning = "suspended"
		case "Disabled":
			versioning = "disabled"
		default:
			return "", "", false
		}
		switch mfaDelete {
		case "Enabled", "Disabled":
			return versioning, mfaDelete, true
		}
		return "", "", false
	}
	inline, ok := r.BlocksOf("versioning")
	if !ok || len(inline) > 1 {
		return "", "", false
	}
	if len(inline) == 0 {
		return "disabled", "Disabled", true
	}
	enabled, ok := inline[0].Bool("enabled", false)
	if !ok {
		return "", "", false
	}
	mfaOn, ok := inline[0].Bool("mfa_delete", false)
	if !ok {
		return "", "", false
	}
	// The legacy block cannot tell "suspended" from "never enabled": false
	// is written by the provider as Suspended once the bucket was versioned.
	if !enabled {
		return "", "", false
	}
	if mfaOn {
		return "enabled", "Enabled", true
	}
	return "enabled", "Disabled", true
}

// awsDataS3Configured reports whether a bucket setting is configured by its
// split resource or its legacy inline block.
func awsDataS3Configured(r Resource, split func(string) (Resource, bool, bool), childType, inlineBlock string) (on, ok bool) {
	_, present, ok := split(childType)
	if !ok {
		return false, false
	}
	inline, ok := r.BlocksOf(inlineBlock)
	if !ok {
		return false, false
	}
	return present || len(inline) > 0, true
}

// awsDataS3LifecycleRules counts the enabled lifecycle rules.
func awsDataS3LifecycleRules(r Resource, split func(string) (Resource, bool, bool)) (int, bool) {
	cfg, present, ok := split(s3Lifecycle)
	if !ok {
		return 0, false
	}
	if present {
		rules, ok := cfg.BlocksOf("rule")
		if !ok {
			return 0, false
		}
		n := 0
		for _, rule := range rules {
			status, ok := rule.Str("status", "", false)
			if !ok {
				return 0, false
			}
			if status == "Enabled" {
				n++
			}
		}
		return n, true
	}
	rules, ok := r.BlocksOf("lifecycle_rule")
	if !ok {
		return 0, false
	}
	n := 0
	for _, rule := range rules {
		enabled, ok := rule.Bool("enabled", false)
		if !ok {
			return 0, false
		}
		if enabled {
			n++
		}
	}
	return n, true
}
