// Package repocache stores what the GitHub collector derived from a
// repository's default-branch tree, so a sync that finds the same tree can
// re-emit those rows without fetching the repository's files again. It is a
// cache: an entry that is missing, unreadable or mismatched only costs a full
// read of that repository.
package repocache

import "time"

// Entry is one kind of derivation for one repository of one connector.
// TreeSHA, DefaultBranch and Version identify what Payload was derived from;
// the collector compares all three before it trusts Payload. Payload is opaque
// here.
type Entry struct {
	ConnectorID   string
	Repo          string
	Kind          string
	TreeSHA       string
	DefaultBranch string
	Version       int
	Payload       []byte
	StoredAt      time.Time
}
