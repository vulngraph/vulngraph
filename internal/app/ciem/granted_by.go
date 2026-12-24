package ciem

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
)

// statementSource names one statement of a policy as the source of the
// permissions it grants: the policy's name, the statement's position, and a
// hash of its content. The content hash keeps two different inline policies
// that share a name (one per role) apart, and lets every role a shared
// managed policy is attached to name the same grant.
func statementSource(policyName string, index int, stmt PermissionStatement) string {
	h := fnv.New32a()
	parts := [][]string{{stmt.Effect}, sortedCopy(stmt.Actions), sortedCopy(stmt.NotActions), sortedCopy(stmt.Resources), sortedCopy(stmt.NotResources)}
	for _, p := range parts {
		_, _ = h.Write([]byte(strings.Join(p, "\x00") + "\x01"))
	}
	// json.Marshal orders map keys, so the conditions hash is stable.
	cond, _ := json.Marshal(stmt.Conditions)
	_, _ = h.Write(cond)
	return fmt.Sprintf("%s statement %d (%08x)", policyName, index+1, h.Sum32())
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

// maxGrantedBy bounds how many granting statements a finding names.
const maxGrantedBy = 5

// grantingSources returns the statements that grant a rule's required actions
// (statementSource), sorted and distinct, at most maxGrantedBy and then a
// "+N more" marker, so a cut list never reads as every grant: the grant a
// person would edit to remove the path. An Allow the matching Deny cancels is
// not one; neither is a source with no statement (GCP metadata, Azure RBAC).
func grantingSources(permissions []EffectivePermission, requiredActions []string) []string {
	seen := map[string]bool{}
	for _, action := range requiredActions {
		for _, p := range permissions {
			if p.Effect == EffectDeny || !p.MatchesAction(action) || !strings.Contains(p.SourcePolicy, " statement ") {
				continue
			}
			scope := p.Resource
			if scope == "" {
				scope = "*"
			}
			if scopeDenied(permissions, action, scope, p.Grant) {
				continue
			}
			seen[p.SourcePolicy] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.Sort(out)
	if len(out) > maxGrantedBy {
		return append(out[:maxGrantedBy:maxGrantedBy], fmt.Sprintf("+%d more", len(out)-maxGrantedBy))
	}
	return out
}
