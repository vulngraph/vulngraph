package asset

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/distro"
)

// Package metadata keys a source group reads (pkginventory writes them).
const (
	metaEcosystem     = "ecosystem"
	metaVersion       = "version"
	metaSourcePackage = "source_package"
	metaSourceVersion = "source_version"
)

// SourceGroupKey returns the key binary packages built from one source
// package at one version share, and that source's label ("openssl
// 3.5.6-1~deb13u1"). It is the coordinate the advisory feeds are asked by
// (distro.AdvisoryQuery): in a source-keyed family (Debian, Alpine, …)
// openssl, libssl3t64 and openssl-provider-legacy are asked as openssl at the
// source version, so they carry the same advisories and are one row. A
// package of any other family or ecosystem is asked by its own name and
// groups with nothing: ok is false.
func SourceGroupKey(a Asset) (key, label string, ok bool) {
	if a.Type != "package" {
		return "", "", false
	}
	m := a.Metadata
	eco, name, version := m[metaEcosystem], a.Name, m[metaVersion]
	if f, ok := distro.FamilyOf(eco); !ok || !f.SourceKeyed {
		return "", "", false
	}
	if pkg := m["package"]; pkg != "" {
		name = pkg
	}
	qName, qVersion := distro.AdvisoryQuery(eco, name, version, m[metaSourcePackage], m[metaSourceVersion])
	if m[metaSourcePackage] == "" || qName != m[metaSourcePackage] || qVersion == "" {
		return "", "", false
	}
	return eco + "\x00" + qName + "\x00" + qVersion, qName + " " + qVersion, true
}

// SourceGroupLabel is a package's source group: its key and label
// (SourceGroupKey).
type SourceGroupLabel struct {
	Key, Label string
}

// SourceGroupsByID returns the source group of each package id that has one
// (SourceGroupKey), so another domain groups binary siblings by the same
// notion the Assets list uses. An id with no group, or not in the
// inventory, is absent. A failed read is an error, never an empty map.
func (s *Service) SourceGroupsByID(ctx context.Context, ids []string) (map[string]SourceGroupLabel, error) {
	out := map[string]SourceGroupLabel{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("SourceGroupsByID: %w", err)
	}
	for _, a := range rows {
		if key, label, ok := SourceGroupKey(a); ok {
			out[a.ID] = SourceGroupLabel{Key: key, Label: label}
		}
	}
	return out, nil
}

// SourceGroup is the source package a list row stands for when several of
// its binary packages are on the page: the label, the member packages' names
// in page order (the row's own first), and its findings deduplicated by issue
// (CVE) across the members. IssuesKnown is false when a member's findings
// could not be read; IssuesAtLeast when a member had more issue keys than
// were read, so Issues is a lower bound.
type SourceGroup struct {
	Label         string
	Packages      []string
	Issues        int
	IssuesKnown   bool
	IssuesAtLeast bool
}

// groupBySource folds the binary packages of one source package and version
// into the first of them on the page, keeping page order. A package's
// siblings on other pages stay rows of their own: the grouping reads the page,
// never the table.
func groupBySource(rows []ListedAsset) []ListedAsset {
	heads := map[string]int{}
	out := make([]ListedAsset, 0, len(rows))
	for _, r := range rows {
		key, label, ok := SourceGroupKey(r.Asset)
		if !ok {
			out = append(out, r)
			continue
		}
		i, seen := heads[key]
		if !seen {
			heads[key] = len(out)
			r.Group = &SourceGroup{Label: label, Packages: []string{r.Name}}
			out = append(out, r)
			continue
		}
		head := &out[i]
		head.Members = append(head.Members, r)
		head.Group.Packages = append(head.Group.Packages, r.Name)
	}
	for i := range out {
		if out[i].Group == nil {
			continue
		}
		if len(out[i].Members) == 0 {
			out[i].Group = nil // a group of one is just the package
			continue
		}
		out[i].Group.Issues, out[i].Group.IssuesKnown, out[i].Group.IssuesAtLeast = groupIssues(out[i])
	}
	return out
}

// groupIssues counts the distinct issues across a group's members: the union
// of their issue keys (CVE ids). Unknown when any member's findings are
// unread.
func groupIssues(head ListedAsset) (n int, known, atLeast bool) {
	keys := map[string]bool{}
	for _, r := range append([]ListedAsset{head}, head.Members...) {
		if !r.RiskKnown || !r.TopKnown {
			return 0, false, false
		}
		if r.Top == nil {
			continue
		}
		for _, k := range r.Top.IssueKeys {
			keys[k] = true
		}
		atLeast = atLeast || r.Top.IssuesCapped
	}
	return len(keys), true, atLeast
}
