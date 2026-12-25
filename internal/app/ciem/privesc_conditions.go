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
	keyPassedToService   = "iam:passedtoservice"
	keyPrincipalTag      = "aws:principaltag/"
	conditionGatedDetail = "holds only under a Condition that was not evaluated against an attacker's request, so whether it escalates is unmeasured"
)

// restrictingKeys are the condition keys an attacker holding the grant cannot
// satisfy at will: a pinned policy, a calling service, a network origin, a tag
// on the resource acted on. Only these leave a path unproven. Every other key
// is one the attacker sets on its own request (aws:RequestTag/*, aws:TagKeys,
// aws:RequestedRegion) or one any request meets (aws:SecureTransport), and a
// grant under it is as good as unconditional. A key ending in "/" matches the
// key family. aws:PrincipalTag is evaluated from the holder's own tags when
// they were read (principalTagVerdict), and restricts only when they were
// not. A tag on the resource is a key family under the global prefix and
// under each service's own (ec2:ResourceTag/Name, s3:ExistingObjectTag/env),
// which resourceTagKey matches.
var restrictingKeys = []string{
	"iam:policyarn",
	"aws:calledvia", "aws:calledviafirst", "aws:calledvialast",
	"aws:sourceip", "aws:sourcevpc", "aws:sourcevpce",
	keyPassedToService,
}

func restricting(key string) bool {
	return resourceTagKey(key) || slices.ContainsFunc(restrictingKeys, func(k string) bool {
		return key == k || strings.HasSuffix(k, "/") && strings.HasPrefix(key, k)
	})
}

// resourceTagKey reports whether a lower-cased condition key reads a tag on
// the resource acted on: <service>:resourcetag/<key> for any service (aws
// included), or s3:existingobjecttag/<key>. Such an Allow may cover only
// resources someone else tagged, such as the holder's own instance, unless
// the holder can set the tag itself (holderSetsTag).
func resourceTagKey(key string) bool {
	service, rest, ok := strings.Cut(key, ":")
	if !ok || service == "" {
		return false
	}
	return strings.HasPrefix(rest, "resourcetag/") || strings.HasPrefix(key, "s3:existingobjecttag/")
}

// tagActions are the actions that set a tag a service's resource-tag
// condition key reads. tagFallbackAction (the Resource Groups Tagging API)
// tags a resource of any service.
var tagActions = map[string][]string{
	"ec2": {"ec2:CreateTags"},
	"iam": {"iam:TagRole", "iam:TagUser", "iam:TagPolicy", "iam:TagInstanceProfile"},
	"s3":  {"s3:PutObjectTagging"},
}

const tagFallbackAction = "tag:TagResources"

// holderSetsTag reports whether the holder can set the resource tag that key
// (a condition on an Allow of action over scope) reads: a free Allow (no
// restricting condition of its own, no Deny over it) of the service's tag
// action on a resource covering scope. Such a holder tags any resource and
// then acts on it, so the condition does not restrict it. The service of an
// aws:ResourceTag key is the gated action's.
func holderSetsTag(permissions []EffectivePermission, key, action, scope string, holder holderTags) bool {
	lk := strings.ToLower(key)
	if !resourceTagKey(lk) {
		return false
	}
	service, _, _ := strings.Cut(lk, ":")
	if service == "aws" {
		service, _, _ = strings.Cut(strings.ToLower(action), ":")
	}
	actions := append(slices.Clone(tagActions[service]), tagFallbackAction)
	for _, tagAction := range actions {
		for _, t := range permissions {
			if t.Effect != EffectAllow || !t.MatchesAction(tagAction) || !t.CoversResource(scope) {
				continue
			}
			if scopeDenied(permissions, tagAction, scope, t.Grant) || len(restrictingConditionKeys(t.Conditions, holder)) > 0 {
				continue
			}
			return true
		}
	}
	return false
}

// holderTags is what a Condition on aws:PrincipalTag is judged against: the
// holder's tags, and whether they were read at all.
type holderTags struct {
	tags  map[string]string
	known bool
}

// techniquePermissions drops the Allows a rule's technique cannot use: one
// whose aws:PrincipalTag condition the holder's read tags do not meet (it
// never applies to the holder), and a PassRole grant whose
// iam:PassedToService condition admits none of the technique's services (a
// role passable only to SSM cannot be handed to a new Lambda). Such a PassRole
// Allow is dropped only when it grants none of the rule's other actions; one
// that does is kept, and conditionGate weighs it.
func techniquePermissions(rule PrivescRule, permissions []EffectivePermission, holder holderTags) []EffectivePermission {
	services, passes := passRoleServices[rule.ID]
	return slices.DeleteFunc(slices.Clone(permissions), func(p EffectivePermission) bool {
		if p.Effect != EffectAllow {
			return false
		}
		if v := principalTagVerdict(p.Conditions, holder); v == conditionNever {
			return true
		}
		if !passes || !p.MatchesAction(actionPassRole) {
			return false
		}
		if admits, decided := passedToServiceAdmits(p.Conditions, services); !decided || admits {
			return false
		}
		return !slices.ContainsFunc(rule.RequiredActions, func(a string) bool { return a != actionPassRole && p.MatchesAction(a) })
	})
}

// conditionGate names the required actions of a detected path that only an
// Allow gated by a restricting condition grants, each with the restricting
// keys, e.g. "iam:AttachRolePolicy (iam:PolicyARN)". Empty means every
// required action has an Allow an attacker holding it can use: unconditional,
// or under keys the attacker controls. A PassRole Allow whose
// iam:PassedToService admits the technique's service is unrestricted for that
// technique.
//
// A restricting condition is not evaluated against an attacker's request: an
// iam:PolicyARN pin or an aws:CalledVia may make the technique impossible. So
// a gated path is never proven.
func conditionGate(rule PrivescRule, permissions []EffectivePermission, holder holderTags) []string {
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
			residual := restrictingConditionKeys(p.Conditions, holder)
			if action == actionPassRole {
				if admits, decided := passedToServiceAdmits(p.Conditions, passRoleServices[rule.ID]); decided && admits {
					residual = slices.DeleteFunc(residual, func(k string) bool { return strings.EqualFold(k, keyPassedToService) })
				}
			}
			residual = slices.DeleteFunc(residual, func(k string) bool {
				return holderSetsTag(permissions, k, action, scope, holder)
			})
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

// restrictingConditionKeys lists the keys of a Condition block that restrict
// the holder (restricting), as written. aws:PrincipalTag restricts only when
// the holder's tags were not read, or the operator is not one this evaluates.
func restrictingConditionKeys(conds map[string]map[string][]string, holder holderTags) []string {
	var keys []string
	for op, kv := range conds {
		for k, values := range kv {
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, keyPrincipalTag) {
				if tagConditionHolds(op, lk, values, holder) != conditionAlways {
					keys = append(keys, k)
				}
				continue
			}
			if restricting(lk) {
				keys = append(keys, k)
			}
		}
	}
	return keys
}

type conditionVerdict int

const (
	conditionUnknown conditionVerdict = iota
	conditionAlways
	conditionNever
)

// principalTagVerdict judges every aws:PrincipalTag condition of a block
// against the holder's tags: never when the read tags fail one (the Allow
// does not apply to the holder), always when they meet all of them (or there
// are none), unknown otherwise.
func principalTagVerdict(conds map[string]map[string][]string, holder holderTags) conditionVerdict {
	verdict := conditionAlways
	for op, kv := range conds {
		for k, values := range kv {
			lk := strings.ToLower(k)
			if !strings.HasPrefix(lk, keyPrincipalTag) {
				continue
			}
			switch tagConditionHolds(op, lk, values, holder) {
			case conditionNever:
				return conditionNever
			case conditionUnknown:
				verdict = conditionUnknown
			}
		}
	}
	return verdict
}

// tagConditionHolds evaluates one aws:PrincipalTag/<key> condition. The tags
// are known when the holder's tag set was read; a tag it lacks then fails a
// positive operator. IfExists passes on an absent tag.
func tagConditionHolds(op, key string, values []string, holder holderTags) conditionVerdict {
	match, ok := stringOperator(op)
	if !ok || !holder.known {
		return conditionUnknown
	}
	tag := strings.TrimPrefix(key, keyPrincipalTag)
	value, present := "", false
	for k, v := range holder.tags {
		if strings.EqualFold(k, tag) {
			value, present = v, true
		}
	}
	switch {
	case !present && strings.HasSuffix(op, "IfExists"):
		return conditionAlways
	case !present:
		return conditionNever
	case match(values, value):
		return conditionAlways
	}
	return conditionNever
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
