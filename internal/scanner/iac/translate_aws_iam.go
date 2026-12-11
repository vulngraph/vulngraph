package iac

import (
	"maps"
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/awspolicy"
)

// awsIAMTranslators: customer-managed policies (internal/collect/aws/
// iam_groups.go customerPolicyAsset) and roles (iam.go).
var awsIAMTranslators = map[string]translator{
	"aws_iam_policy": {provider: asset.ProviderAWS, assetType: "iam_policy", build: iamPolicy},
	// The role checks over its attached and inline policies read the
	// collector's encoded `policies` list, which a declaration does not have.
	"aws_iam_role": {provider: asset.ProviderAWS, assetType: "iam_role", build: iamRole, opaque: []string{"policies"}},
}

// iamPolicy grades a declared customer-managed policy's document with the
// collector's own grader (awspolicy.IdentityGrants). A document built from a
// data source or a resource attribute is unknown. Attachment and boundary
// counts are facts of the account, so they stay absent.
func iamPolicy(r Resource, _ *Index) (translation, bool) {
	m := meta{"managed_by": "customer"}
	if doc, ok := r.Str("policy", "", false); ok {
		if facts, ok := awspolicy.IdentityGrants(doc); ok {
			maps.Copy(m, awspolicy.GrantMetadata(facts))
		}
	}
	m.str("policy_name", name(r, "name"), name(r, "name") != "")
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}

// iamRole grades a declared role's trust policy with the CIEM trust
// evaluator the collector uses. Usage, attached-policy and dormancy facts
// exist only once the role does.
func iamRole(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	if doc, ok := r.Str("assume_role_policy", "", false); ok && doc != "" {
		m["public_trust"] = strconv.FormatBool(ciem.EvaluateTrustPolicy(doc).PublicEntry)
	}
	return translation{Meta: m, Name: name(r, "name"), Tags: knownTags(r)}, true
}
