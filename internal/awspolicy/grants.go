package awspolicy

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// kmsDecryptActions are the actions FSBP KMS.1/KMS.2 block on all keys: either
// one lets the holder read any data encrypted under any key in the account.
var kmsDecryptActions = []string{"kms:decrypt", "kms:reencryptfrom"}

// GrantFacts is what one identity-policy document grants, for the policy-level
// checks (FSBP IAM.1, IAM.21, KMS.1/KMS.2). The collector reads it from a
// fetched document and the IaC scanner from a declared one, so both grade the
// same document the same way.
type GrantFacts struct {
	FullAdmin        bool     // an Allow of Action "*" on Resource "*"
	ServiceWildcards []string // "service:*" actions an Allow grants, sorted, lowercased
	KMSDecryptAll    bool     // an Allow covering kms:Decrypt/ReEncryptFrom on Resource "*"
}

type identityStatement struct {
	Effect   string          `json:"Effect"`
	Action   json.RawMessage `json:"Action"`
	Resource json.RawMessage `json:"Resource"`
}

// IdentityGrants evaluates a policy document. ok is false when it does not
// parse, so the caller writes nothing rather than an unread "grants nothing".
//
// NotAction statements are skipped: their reach is the complement of a list,
// and reading them as Action "*" would invent admin grants. A NotAction admin
// grant still shows up in the principal's effective-permission `admin` verdict.
func IdentityGrants(doc string) (GrantFacts, bool) {
	var p struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if doc == "" || json.Unmarshal([]byte(doc), &p) != nil || len(p.Statement) == 0 {
		return GrantFacts{}, false
	}
	var stmts []identityStatement
	if json.Unmarshal(p.Statement, &stmts) != nil {
		var one identityStatement
		if json.Unmarshal(p.Statement, &one) != nil {
			return GrantFacts{}, false
		}
		stmts = []identityStatement{one}
	}
	var f GrantFacts
	for _, s := range stmts {
		if !strings.EqualFold(s.Effect, "Allow") || len(s.Action) == 0 {
			continue
		}
		actions := ActionPatterns(s.Action)
		// "*:*" is the service-qualified spelling of every action; read it as
		// "*" so it neither hides a full-admin grant nor counts as a service.
		for i, a := range actions {
			if a == "*:*" {
				actions[i] = "*"
			}
		}
		allResources := slices.Contains(stringList(s.Resource), "*")
		if allResources && slices.Contains(actions, "*") {
			f.FullAdmin = true
		}
		for _, a := range actions {
			if svc, ok := strings.CutSuffix(a, ":*"); ok && svc != "" && !strings.Contains(svc, "*") && !slices.Contains(f.ServiceWildcards, a) {
				f.ServiceWildcards = append(f.ServiceWildcards, a)
			}
		}
		if allResources && slices.ContainsFunc(kmsDecryptActions, func(k string) bool {
			return slices.ContainsFunc(actions, func(p string) bool { return ActionPatternCovers(p, k) })
		}) {
			f.KMSDecryptAll = true
		}
	}
	slices.Sort(f.ServiceWildcards)
	return f, true
}

// GrantMetadata is the iam_policy keys a read document supports.
func GrantMetadata(f GrantFacts) map[string]string {
	return map[string]string{
		"full_admin":                strconv.FormatBool(f.FullAdmin),
		"service_wildcard_actions":  strings.Join(f.ServiceWildcards, ","),
		"kms_decrypt_all_resources": strconv.FormatBool(f.KMSDecryptAll),
	}
}

// ActionPatterns returns a statement's Action patterns, lowercased. An absent
// Action yields "*" (an Action-less statement is invalid IAM, so err toward
// the broad reading rather than silently clearing).
func ActionPatterns(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return []string{"*"}
	}
	lower := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, a := range in {
			out = append(out, strings.ToLower(a))
		}
		return out
	}
	var single string
	if json.Unmarshal(raw, &single) == nil {
		return lower([]string{single})
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return lower(list)
	}
	return []string{"*"}
}

// ActionPatternCovers reports whether an IAM action pattern covers a concrete
// (lowercased) action name.
func ActionPatternCovers(pattern, action string) bool {
	if pattern == "*" || pattern == action {
		return true
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(action, prefix)
	}
	return false
}

// stringList reads a string-or-array-of-strings policy field.
func stringList(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	return nil
}
