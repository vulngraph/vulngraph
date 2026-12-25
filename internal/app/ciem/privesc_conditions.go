package ciem

import (
	"slices"
	"strings"
)

// passRoleServices are the service principals each iam:PassRole technique
// hands the role to: the value iam:PassedToService takes on its request. A
// PassRole grant pinned to other services cannot carry the technique.
var passRoleServices = map[string][]string{
	"aws-privesc-10": {"lambda.amazonaws.com"},
	"aws-privesc-11": {"ec2.amazonaws.com"},
	"aws-privesc-12": {"glue.amazonaws.com"},
	"aws-privesc-13": {"cloudformation.amazonaws.com"},
	"aws-privesc-14": {"sagemaker.amazonaws.com"},
	"aws-privesc-24": {"ecs-tasks.amazonaws.com"},
	"aws-privesc-25": {"ecs-tasks.amazonaws.com"},
	"aws-privesc-26": {"codebuild.amazonaws.com"},
	"aws-privesc-27": {"datapipeline.amazonaws.com", "elasticmapreduce.amazonaws.com", "ec2.amazonaws.com"},
}

const (
	actionPassRole       = "iam:PassRole"
	keyPassedToService   = "iam:PassedToService"
	conditionGatedDetail = "holds only under a Condition that was not evaluated against an attacker's request, so whether it escalates is unmeasured"
)

// techniquePermissions drops the Allows a rule's technique cannot use: a
// PassRole grant whose iam:PassedToService condition admits none of the
// technique's services (a role passable only to SSM cannot be handed to a new
// Lambda). Such an Allow is dropped only when it grants none of the rule's
// other actions; one that does is kept, and conditionGate weighs it.
func techniquePermissions(rule PrivescRule, permissions []EffectivePermission) []EffectivePermission {
	services, ok := passRoleServices[rule.ID]
	if !ok {
		return permissions
	}
	return slices.DeleteFunc(slices.Clone(permissions), func(p EffectivePermission) bool {
		if p.Effect != EffectAllow || !p.MatchesAction(actionPassRole) {
			return false
		}
		if admits, decided := passedToServiceAdmits(p.Conditions, services); !decided || admits {
			return false
		}
		return !slices.ContainsFunc(rule.RequiredActions, func(a string) bool { return a != actionPassRole && p.MatchesAction(a) })
	})
}

// conditionGate names the required actions of a detected path that only a
// Condition-gated Allow grants, each with the condition keys gating it, e.g.
// "iam:AttachRolePolicy (iam:PolicyARN)". Empty means every required action
// has an Allow that holds unconditionally. A PassRole Allow whose
// iam:PassedToService admits the technique's service is unconditional for
// that technique; it is gated only by its other keys.
//
// IAM conditions are not evaluated against an attacker's request here: an
// iam:PolicyARN pin, an aws:CalledVia, a request-tag match may each make the
// technique impossible. So a gated path is never proven.
func conditionGate(rule PrivescRule, permissions []EffectivePermission) []string {
	var out []string
	for _, action := range rule.RequiredActions {
		var keys []string
		free := false
		for _, p := range permissions {
			if p.Effect != EffectAllow || !p.MatchesAction(action) {
				continue
			}
			scope := p.Resource
			if scope == "" {
				scope = "*"
			}
			if scopeDenied(permissions, action, scope, p.Grant) {
				continue
			}
			residual := conditionKeys(p.Conditions)
			if action == actionPassRole {
				if admits, decided := passedToServiceAdmits(p.Conditions, passRoleServices[rule.ID]); decided && admits {
					residual = slices.DeleteFunc(residual, func(k string) bool { return strings.EqualFold(k, keyPassedToService) })
				}
			}
			if len(residual) == 0 {
				free = true
				break
			}
			keys = append(keys, residual...)
		}
		if free || len(keys) == 0 {
			continue
		}
		slices.Sort(keys)
		out = append(out, action+" ("+strings.Join(slices.Compact(keys), ", ")+")")
	}
	return out
}

// conditionGatedEscalation is the escalation detail of a gated path.
func conditionGatedEscalation(gate []string) string {
	return "the grant of " + strings.Join(gate, "; ") + " " + conditionGatedDetail
}

// conditionKeys lists a Condition block's keys, as written.
func conditionKeys(conds map[string]map[string][]string) []string {
	var keys []string
	for _, kv := range conds {
		for k := range kv {
			keys = append(keys, k)
		}
	}
	return keys
}

// passedToServiceAdmits evaluates an Allow's iam:PassedToService condition
// against a pass to any of services. decided is false when the block holds the
// key under an operator this does not evaluate. A block without the key admits
// every service. Every operator on the key must hold (AND). The key is single
// valued and always present on a PassRole request, so a ForAnyValue/ForAllValues
// qualifier and an IfExists suffix evaluate as the bare operator.
func passedToServiceAdmits(conds map[string]map[string][]string, services []string) (admits, decided bool) {
	admits = true
	for op, kv := range conds {
		for key, values := range kv {
			if !strings.EqualFold(key, keyPassedToService) {
				continue
			}
			match, ok := stringOperator(op)
			if !ok {
				return false, false
			}
			if !slices.ContainsFunc(services, func(s string) bool { return match(values, s) }) {
				admits = false
			}
		}
	}
	return admits, true
}

// stringOperator returns the test an IAM string condition operator applies
// to one request value, false for an operator it does not know.
func stringOperator(op string) (func(values []string, v string) bool, bool) {
	base := op
	if i := strings.Index(base, ":"); i >= 0 {
		base = base[i+1:] // ForAnyValue: / ForAllValues:
	}
	base = strings.TrimSuffix(base, "IfExists")
	anyOf := func(eq func(pattern, v string) bool) func([]string, string) bool {
		return func(values []string, v string) bool {
			return slices.ContainsFunc(values, func(p string) bool { return eq(p, v) })
		}
	}
	not := func(f func([]string, string) bool) func([]string, string) bool {
		return func(values []string, v string) bool { return !f(values, v) }
	}
	equals := anyOf(func(p, v string) bool { return p == v })
	foldEquals := anyOf(strings.EqualFold)
	like := anyOf(func(p, v string) bool { return wildcardMatchDP(p, v) })
	switch base {
	case "StringEquals":
		return equals, true
	case "StringEqualsIgnoreCase":
		return foldEquals, true
	case "StringLike":
		return like, true
	case "StringNotEquals":
		return not(equals), true
	case "StringNotEqualsIgnoreCase":
		return not(foldEquals), true
	case "StringNotLike":
		return not(like), true
	}
	return nil, false
}
