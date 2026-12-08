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
	where    bool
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
	s := statement{verb: strings.ToLower(m[3]), resource: strings.ToLower(m[4]), where: strings.TrimSpace(m[6]) != ""}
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

// policyGrants lists the principals other than the tenancy Administrators
// group that hold a tenancy-wide, unconditioned grant: unrestricted is manage
// on all-resources, adminUpdate is manage on anything that can change the
// Administrators group (groups, users, identity-family or all-resources)
// without a where-clause naming a target group.
func policyGrants(statements []string, adminGroupID string) (unrestricted, adminUpdate []string) {
	seenU, seenA := map[string]bool{}, map[string]bool{}
	for _, text := range statements {
		s, ok := parseStatement(text)
		if !ok || !s.tenancy || s.verb != "manage" {
			continue
		}
		for _, sub := range s.subjects {
			if sub.isAdmin(adminGroupID) {
				continue
			}
			l := sub.label()
			if s.resource == "all-resources" && !s.where && !seenU[l] {
				seenU[l] = true
				unrestricted = append(unrestricted, l)
			}
			if !seenA[l] && !(s.where && strings.Contains(strings.ToLower(text), "target.group.name")) &&
				slices.Contains([]string{"all-resources", "groups", "users", "identity-family"}, s.resource) {
				seenA[l] = true
				adminUpdate = append(adminUpdate, l)
			}
		}
	}
	slices.Sort(unrestricted)
	slices.Sort(adminUpdate)
	return unrestricted, adminUpdate
}
