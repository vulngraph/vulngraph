package oci

import (
	"regexp"
	"slices"
	"strings"
)

// statement is one parsed IAM policy statement of the form
// "Allow <subject> to <verb> <resource> in <location> [where ...]".
type statement struct {
	subjects []subject
	verb     string
	resource string
	tenancy  bool
	where    string
}

type subject struct {
	kind string // group, dynamic-group or any-user
	name string
	id   string
}

var statementPattern = regexp.MustCompile(`(?is)^\s*allow\s+(group|dynamic-group|any-user)\s+(.*?)\s*to\s+([a-z-]+)\s+([a-z0-9-]+)\s+in\s+(tenancy|compartment\s+.+?)(\s+where\s+.*)?\s*$`)

// parseStatement reads the statements the posture checks care about. A
// statement it cannot parse is reported as not ok and never counts as a grant.
func parseStatement(text string) (statement, bool) {
	m := statementPattern.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil {
		return statement{}, false
	}
	kind := strings.ToLower(m[1])
	s := statement{verb: strings.ToLower(m[3]), resource: strings.ToLower(m[4]), where: whereClause(m[6])}
	s.tenancy = strings.EqualFold(strings.TrimSpace(m[5]), "tenancy")
	if kind == "any-user" {
		s.subjects = []subject{{kind: kind, name: kind}}
		return s, true
	}
	for _, raw := range strings.Split(m[2], ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return statement{}, false
		}
		if id, ok := strings.CutPrefix(strings.ToLower(raw), "id "); ok {
			s.subjects = append(s.subjects, subject{kind: kind, id: strings.TrimSpace(raw[len(raw)-len(id):])})
			continue
		}
		name := strings.NewReplacer("'", "", `"`, "").Replace(raw)
		if domain, group, ok := strings.Cut(name, "/"); ok && strings.EqualFold(domain, "default") {
			name = group
		}
		s.subjects = append(s.subjects, subject{kind: kind, name: name})
	}
	return s, true
}

// whereClause returns the condition text after the "where" keyword, or "".
func whereClause(tail string) string {
	tail = strings.TrimSpace(tail)
	if tail == "" {
		return ""
	}
	return strings.TrimSpace(tail[len("where"):])
}

func (s subject) isAdmin(adminGroupID string) bool {
	if s.kind != "group" {
		return false
	}
	if s.id != "" {
		return s.id == adminGroupID
	}
	return strings.EqualFold(s.name, "Administrators")
}

func (s subject) label() string {
	if s.id != "" {
		return "id " + s.id
	}
	return s.name
}

// excludeAdminsPattern matches a where-clause condition that rules out the
// Administrators group as the target, in any case, quote style and spacing.
var excludeAdminsPattern = regexp.MustCompile(`(?i)target\.group\.name\s*!=\s*['"]administrators['"]`)

// anyWrapperPattern matches an "any" condition list, inside which one
// exclusion no longer excludes anything.
var anyWrapperPattern = regexp.MustCompile(`(?i)\bany\s*\{`)

// excludeAdminsByID matches the same exclusion written with the group's OCID.
var excludeAdminsByID = regexp.MustCompile(`(?i)target\.group\.id\s*!=\s*['"]([^'"]+)['"]`)

// excludesAdmins reports whether a where-clause provably keeps the statement
// away from the Administrators group: it must contain a != comparison of the
// target group's name with Administrators, or of its id with the Administrators
// group's OCID, outside any "any" list. A clause that merely mentions the
// target group, compares it with =, or that this parser cannot interpret is
// treated as no exclusion, the safe reading for a grant check.
func excludesAdmins(where, adminGroupID string) bool {
	if anyWrapperPattern.MatchString(where) {
		return false
	}
	if excludeAdminsPattern.MatchString(where) {
		return true
	}
	for _, m := range excludeAdminsByID.FindAllStringSubmatch(where, -1) {
		if adminGroupID != "" && m[1] == adminGroupID {
			return true
		}
	}
	return false
}

// policyGrants lists the principals other than the tenancy Administrators
// group that hold a tenancy-wide grant: unrestricted is manage on
// all-resources without a where-clause, adminUpdate is use or manage on
// anything that can change the Administrators group (groups, users,
// identity-family or all-resources) without a where-clause that excludes the
// Administrators group.
func policyGrants(statements []string, adminGroupID string) (unrestricted, adminUpdate []string) {
	seenU, seenA := map[string]bool{}, map[string]bool{}
	for _, text := range statements {
		s, ok := parseStatement(text)
		if !ok || !s.tenancy || (s.verb != "manage" && s.verb != "use") {
			continue
		}
		for _, sub := range s.subjects {
			if sub.isAdmin(adminGroupID) {
				continue
			}
			l := sub.label()
			if s.verb == "manage" && s.resource == "all-resources" && s.where == "" && !seenU[l] {
				seenU[l] = true
				unrestricted = append(unrestricted, l)
			}
			if !seenA[l] && !excludesAdmins(s.where, adminGroupID) && slices.Contains([]string{"all-resources", "groups", "users", "identity-family"}, s.resource) {
				seenA[l] = true
				adminUpdate = append(adminUpdate, l)
			}
		}
	}
	slices.Sort(unrestricted)
	slices.Sort(adminUpdate)
	return unrestricted, adminUpdate
}
