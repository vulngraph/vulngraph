package correlate

import (
	"maps"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// A complete rule context is decoded and held at once, so it carries no
// identity policy documents. They are the bulk of a principal row: the
// collector stores every attached managed policy in full, so ~3,500 roles
// outgrew the 16 MiB context budget and failed every sweep. Only the rules
// that evaluate permissions read them (evaluatesIdentityPolicies). Each of
// those reads principals one page at a time instead of as context
// (TestPolicyEvaluatingRulesPagePrincipals), and a context read for one is
// never projected, so a mistake there fails the budget loudly instead of
// evaluating principals without their policies.
//
// A role whose trust document exists only inside `policies` (stored before the
// collector wrote trust_policy) keeps it: trustPolicies falls back to it.
func projectsContextPolicies(a asset.Asset) bool {
	if _, ok := a.Metadata["policies"]; !ok {
		return false
	}
	switch a.Type {
	case "iam_user":
		return true
	case "iam_role":
		return a.Metadata["trust_policy"] != ""
	}
	return false
}

// evaluatesIdentityPolicies reports whether rule reads principals' identity
// policies, so a complete context must keep them. TestPolicyEvaluatingRulesPagePrincipals
// derives the set from the source and pins it here.
func evaluatesIdentityPolicies(rule Rule) bool {
	switch rule.(type) {
	case IAMCanAssume, stagedCanAssume, IAMEffectivePermissions, SecretAccess:
		return true
	}
	return false
}

// projectedContextMetadata returns the metadata a context holds for a, when
// it differs from a's own.
func projectedContextMetadata(a asset.Asset) (map[string]string, bool) {
	if !projectsContextPolicies(a) {
		return nil, false
	}
	projected := maps.Clone(a.Metadata)
	delete(projected, "policies")
	return projected, true
}

// projectContextRow applies the context projection to a freshly decoded row.
func projectContextRow(a *asset.Asset) {
	if projectsContextPolicies(*a) {
		delete(a.Metadata, "policies")
	}
}
