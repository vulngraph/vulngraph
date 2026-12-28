package corpus

import "strings"

// Manifest is MANIFEST.json: where every record came from, under which
// licence, when it was recorded and what was trimmed from it.
type Manifest struct {
	Recorded string `json:"recorded"`
	API      string `json:"api"`
	Recorder string `json:"recorder"`
	// KeptFields are the OSV fields a trimmed record keeps: those
	// osv.ParseVuln reads. Every other field is removed.
	KeptFields []string `json:"kept_fields"`
	// Sources is the licence table, keyed by Source.Key.
	Sources  map[string]Source `json:"sources"`
	Excluded []Excluded        `json:"excluded_sources"`
	Queries  int               `json:"queries"`
	Records  []Record          `json:"records"`
}

// Record is one advisory document's provenance.
type Record struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	License  string `json:"license"`
	Recorded string `json:"recorded"`
	Modified string `json:"modified"`
	URL      string `json:"url"`
	// Trimmed lists the fields removed ("references",
	// "affected[].database_specific") and, when entries were dropped,
	// "affected[]: kept K of N entries".
	Trimmed []string `json:"trimmed"`
}

// Source is one advisory database included in the recording.
type Source struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	IDPrefixes  []string `json:"id_prefixes"`
	License     string   `json:"license"`
	LicenseURL  string   `json:"license_url"`
	Origin      string   `json:"origin"`
	Attribution string   `json:"attribution"`
}

// Excluded is an advisory database deliberately left out of the recording.
type Excluded struct {
	Name    string `json:"name"`
	License string `json:"license"`
	Reason  string `json:"reason"`
}

// modifiedNotice is the CC-BY 4.0 §3(a)(1)(B) statement that the records
// were changed.
const modifiedNotice = "Records were modified: trimmed to the fields Vulngraph's OSV client parses, and affected[] entries that cannot change a recorded package's answer were removed. Recorded from api.osv.dev."

// Sources is every advisory database the recording may hold. Each licence
// was read from the OSV.dev data-sources page and the upstream publisher on
// 2026-12-28. The recorder refuses an advisory whose id matches none of
// them: a source whose licence is unconfirmed, ShareAlike or NonCommercial
// is not included.
var Sources = []Source{
	{
		Key: "debian", Name: "Debian Security Advisories, converted by OSV.dev",
		IDPrefixes: []string{"DEBIAN-CVE", "DSA", "DLA", "DTSA"},
		License:    "CC-BY-4.0", LicenseURL: "https://creativecommons.org/licenses/by/4.0/",
		Origin: "https://storage.googleapis.com/debian-osv/index.html (licence: https://github.com/google/osv.dev/blob/master/vulnfeeds/DATA_LICENSE.md; upstream Debian material: https://www.debian.org/license)",
		Attribution: "Debian Security Tracker and Debian Security Advisories, © Software in the Public Interest, Inc. and others; " +
			"converted to OSV by OSV.dev (Google LLC). " + modifiedNotice,
	},
	{
		Key: "redhat", Name: "Red Hat Security Data",
		IDPrefixes: []string{"RHSA", "RHBA", "RHEA"},
		License:    "CC-BY-4.0", LicenseURL: "https://creativecommons.org/licenses/by/4.0/",
		Origin:      "https://access.redhat.com/security/data",
		Attribution: "Red Hat Security Data, © Red Hat, Inc.; each record links its original erratum at https://access.redhat.com/errata/<id>. " + modifiedNotice,
	},
}

// ExcludedSources are databases a recorded package's ecosystem draws on that
// are left out, with the reason.
var ExcludedSources = []Excluded{
	{Name: "Ubuntu Security Notices (USN-*, UBUNTU-CVE-*)", License: "CC-BY-SA-4.0",
		Reason: "ShareAlike: modified records would have to be relicensed CC-BY-SA, which does not suit this Apache-2.0 repository"},
	{Name: "Alpine SecDB", License: "CC-BY-SA-4.0", Reason: "ShareAlike"},
	{Name: "Chainguard / Wolfi", License: "CC-BY-NC-ND-4.0", Reason: "NonCommercial, NoDerivatives"},
}

// SourceFor returns the source an advisory id belongs to.
func SourceFor(id string) (Source, bool) {
	prefix := IDPrefix(id)
	for _, s := range Sources {
		for _, p := range s.IDPrefixes {
			if p == prefix {
				return s, true
			}
		}
	}
	return Source{}, false
}

// RecordURL is where a record's original is published.
func RecordURL(id string) string {
	if s, ok := SourceFor(id); ok && s.Key == "redhat" {
		return "https://access.redhat.com/errata/" + strings.ReplaceAll(id, "_", ":")
	}
	return "https://osv.dev/vulnerability/" + id
}
