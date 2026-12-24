package osv

// dataNotices are the distribution notice summaries that announce new
// reference data rather than a fix: Debian's "tzdata - new timezone database"
// DLAs and DSAs, its and Ubuntu's CA bundle refreshes, Debian's release-table
// updates. Matched exactly, and only on a notice naming no CVE, so a notice the
// vendor files as a "security update" (a distrusted CA removed, a keyring
// rotated) keeps its severity. Each value is what the finding says it is.
var dataNotices = map[string]string{
	"tzdata - new timezone database":           "timezone database update",
	"ca-certificates - CA certificates update": "CA certificate bundle update",
	"ca-certificates update":                   "CA certificate bundle update",
	"distro-info-data - database update":       "release table update",
}

// dataNotice is the notice type of an advisory that is a data notice, "" for
// any other: one naming a CVE, a malicious-package record, or a summary not in
// dataNotices.
func (v Vuln) dataNotice() string {
	if IsMalicious(v.ID) || len(cveIDs(v.Aliases, v.Upstream)) > 0 {
		return ""
	}
	return dataNotices[v.Summary]
}
