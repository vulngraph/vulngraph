package ciem

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/awspolicy"
)

// GitHubOIDCPosture describes the widest GitHub web-identity grant in a fully
// parsed trust policy. Read is false when the document cannot be decoded.
type GitHubOIDCPosture struct {
	Read, Unscoped, WildcardRepo, WildcardRef, MissingAudience bool
	Subjects                                                   []string
}

// InspectGitHubOIDCTrust reuses IAM trust parsing and the GitHub subject parser
// shared with federation correlation.
func InspectGitHubOIDCTrust(document string) GitHubOIDCPosture {
	var result GitHubOIDCPosture
	statements := parseTrustStatements(document)
	if len(statements) == 0 {
		return result
	}
	for _, stmt := range statements {
		principal := stmt.Principal
		principalReadable := githubPosturePrincipalReadable(principal)
		if len(principal) == 0 && strings.EqualFold(stmt.Effect, "Deny") {
			principal = stmt.NotPrincipal
			var value string
			principalReadable = githubPosturePrincipalReadable(principal) || json.Unmarshal(principal, &value) == nil && value != ""
		}
		if (!strings.EqualFold(stmt.Effect, "Allow") && !strings.EqualFold(stmt.Effect, "Deny")) || !principalReadable || len(rawJSONStrings(stmt.Action)) == 0 && len(rawJSONStrings(stmt.NotAction)) == 0 {
			return GitHubOIDCPosture{}
		}
		if len(stmt.Condition) > 0 && strings.TrimSpace(string(stmt.Condition)) != "null" {
			_, readable := awspolicy.CallerRestriction(stmt.Condition)
			if !readable || stmt.conditions() == nil {
				return GitHubOIDCPosture{}
			}
		}
	}
	result.Read = true
	subjects := map[string]bool{}
	for _, stmt := range statements {
		providers := slices.DeleteFunc(stmt.federatedPrincipals(), func(v string) bool {
			return !strings.HasSuffix(strings.ToLower(v), "/token.actions.githubusercontent.com")
		})
		if !strings.EqualFold(stmt.Effect, "Allow") || !githubPostureCoversWebIdentity(stmt) || len(providers) == 0 {
			continue
		}
		required, _ := githubPostureConditions(stmt.conditions())
		blocked := false
		for _, deny := range statements {
			if !strings.EqualFold(deny.Effect, "Deny") || !githubPostureCoversWebIdentity(deny) || !githubDenyCoversProviders(deny, providers) {
				continue
			}
			conditions := deny.conditions()
			if len(conditions) == 0 {
				blocked = true
				break
			}
			// Only a sole subject test constrains every otherwise allowed token.
			if len(conditions) == 1 {
				for op, kv := range conditions {
					_, negated := awspolicy.PresentKeyOperator(op)
					if len(kv) == 1 && negated && strings.Contains(strings.ToLower(op), "string") {
						for key, raw := range kv {
							if strings.EqualFold(key, "token.actions.githubusercontent.com:sub") {
								required = append(required, postureCondition{values: anyStrings(raw), like: strings.Contains(strings.ToLower(op), "like")})
							}
						}
					}
				}
			}
		}
		if blocked {
			continue
		}
		// Conditions on the same statement are ANDed; the narrowest required
		// condition bounds the grant. Values inside one condition are ORed.
		scope := 3 // unscoped
		for _, cond := range required {
			if len(cond.values) == 0 {
				continue
			}
			conditionScope := 0
			for _, value := range cond.values {
				subjects[value] = true
				if cond.like {
					conditionScope = max(conditionScope, githubSubjectScope(value))
				}
			}
			scope = min(scope, conditionScope)
		}
		switch scope {
		case 3:
			result.Unscoped = true
		case 2:
			result.WildcardRepo = true
		case 1:
			result.WildcardRef = true
		}
		if !githubAudiencePinned(stmt) {
			result.MissingAudience = true
		}
	}
	result.Subjects = slices.Sorted(maps.Keys(subjects))
	return result
}

func githubDenyCoversProviders(deny trustStatement, providers []string) bool {
	for _, provider := range providers {
		var excluded string
		if len(deny.Principal) == 0 && json.Unmarshal(deny.NotPrincipal, &excluded) == nil && excluded == provider {
			return false
		}
		principal, _ := json.Marshal(map[string]string{"Federated": provider})
		if !deny.coversPrincipalOf(trustStatement{Principal: principal}) {
			return false
		}
	}
	return len(providers) > 0
}

// 0 is constrained, 1 any ref in a repository, 2 several repositories,
// 3 any repository. Repository names are parsed by the correlation parser.
func githubSubjectScope(pattern string) int {
	parts := strings.Split(pattern, ":")
	scope := 3
	for i := 0; i+1 < len(parts); i += 2 {
		key, value := strings.ToLower(parts[i]), parts[i+1]
		switch key {
		case "repo", "repository":
			owner, repo, ok := strings.Cut(value, "/")
			if !ok || owner == "" || strings.ContainsAny(owner, "*?") {
				continue
			}
			if repo == "" || strings.ContainsAny(repo, "*?") {
				scope = min(scope, 2)
			} else {
				scope = min(scope, 0)
			}
		case "repository_owner", "repository_owner_id":
			if value != "" && !strings.ContainsAny(value, "*?") {
				scope = min(scope, 2)
			}
		case "repository_id":
			if value != "" && !strings.ContainsAny(value, "*?") {
				scope = min(scope, 0)
			}
		}
	}
	if scope == 0 && strings.ContainsAny(pattern, "*?") {
		return 1
	}
	return scope
}

func githubAudiencePinned(stmt trustStatement) bool {
	for op, values := range stmt.conditions() {
		lower := strings.ToLower(op)
		matching, _ := awspolicy.PresentKeyOperator(op)
		if !matching || (!strings.Contains(lower, "stringequals") && !strings.Contains(lower, "stringlike")) {
			continue
		}
		for key, raw := range values {
			if !strings.EqualFold(key, "token.actions.githubusercontent.com:aud") {
				continue
			}
			aud := anyStrings(raw)
			exact := func(v string) bool {
				if strings.Contains(lower, "ignorecase") {
					return strings.EqualFold(v, "sts.amazonaws.com")
				}
				return v == "sts.amazonaws.com"
			}
			if len(aud) > 0 && !slices.ContainsFunc(aud, func(v string) bool { return !exact(v) }) {
				return true
			}
		}
	}
	return false
}

// githubPostureConditions uses the same IAM operator classification as the
// federation correlation reader; values within one condition are ORed.
func githubPostureConditions(conditions map[string]map[string]any) (required []postureCondition, excluded bool) {
	for op, kv := range conditions {
		matches, negated := awspolicy.PresentKeyOperator(op)
		if (!matches && !negated) || !strings.Contains(strings.ToLower(op), "string") {
			continue
		}
		for key, raw := range kv {
			if !strings.EqualFold(key, "token.actions.githubusercontent.com:sub") {
				continue
			}
			if negated {
				excluded = true
			} else {
				required = append(required, postureCondition{values: anyStrings(raw), like: strings.Contains(strings.ToLower(op), "like")})
			}
		}
	}
	return required, excluded
}

type postureCondition struct {
	values []string
	like   bool
}

func githubPosturePrincipalReadable(raw json.RawMessage) bool {
	var principal string
	if json.Unmarshal(raw, &principal) == nil {
		return principal == "*"
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || len(obj) == 0 {
		return false
	}
	for _, values := range obj {
		if len(rawJSONStrings(values)) == 0 {
			return false
		}
	}
	return true
}

func githubPostureCoversWebIdentity(stmt trustStatement) bool {
	const action = "sts:AssumeRoleWithWebIdentity"
	if len(stmt.Action) > 0 {
		return stmt.matchesAction(action)
	}
	return !slices.ContainsFunc(rawJSONStrings(stmt.NotAction), func(p string) bool { return WildcardMatch(p, action) })
}
