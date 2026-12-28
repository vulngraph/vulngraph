package main

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/invariants/corpus"
)

const brotliRecord = `{
 "id": "DEBIAN-CVE-2026-111497", "modified": "2026-12-10T09:47:47Z", "published": "2026-10-22T14:17:37Z",
 "schema_version": "1.7.0", "upstream": ["CVE-2026-111497"], "details": "A buffer overflow.",
 "references": [{"type": "ADVISORY", "url": "https://security-tracker.debian.org/tracker/CVE-2026-111497"}],
 "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
 "affected": [
  {"package": {"name": "brotli", "ecosystem": "Debian:12", "purl": "pkg:deb/debian/brotli"},
   "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.9-2+deb12u1"}]}],
   "versions": ["1.0.9-2"], "ecosystem_specific": {"urgency": "not yet assigned", "binaries": ["libbrotli1"]},
   "database_specific": {"source": "https://example.invalid/x.json"}},
  {"package": {"name": "edk2", "ecosystem": "Debian:12"}, "versions": ["2022.11-6"]}
 ]
}`

func TestTrim_KeepsParsedFieldsAndRelevantEntries(t *testing.T) {
	doc, modified, removed, err := trim([]byte(brotliRecord), newRelevance())
	require.NoError(t, err)
	require.Equal(t, "2026-12-10T09:47:47Z", modified)
	require.Equal(t, []string{
		"affected[].database_specific", "affected[].ecosystem_specific.binaries", "affected[].package.purl",
		"modified", "published", "references", "schema_version", "affected[]: kept 1 of 2 entries",
	}, removed)

	var got map[string]any
	require.NoError(t, json.Unmarshal(doc, &got))
	require.NotContains(t, got, "references")
	affected := got["affected"].([]any)
	require.Len(t, affected, 1, "edk2 names no recorded package or version")
	entry := affected[0].(map[string]any)
	require.Equal(t, map[string]any{"urgency": "not yet assigned"}, entry["ecosystem_specific"])

	q := corpus.Query{Ecosystem: "Debian:12", Name: "brotli", Version: "1.0.9-2", IDs: []string{"DEBIAN-CVE-2026-111497"}}
	require.NoError(t, sameAnswers(
		map[string][]byte{q.IDs[0]: []byte(brotliRecord)}, map[string][]byte{q.IDs[0]: doc}, []corpus.Query{q}))
}

// A record whose every entry is irrelevant keeps one, so it never reads as
// a record listing no affected package at all.
func TestTrim_NeverEmptiesAffected(t *testing.T) {
	doc, _, _, err := trim([]byte(`{"id":"DSA-1-1","published":"2024-01-01T00:00:00Z","affected":[{"package":{"name":"edk2","ecosystem":"Debian:12"}}]}`), newRelevance())
	require.NoError(t, err)
	require.Contains(t, string(doc), "edk2")
}

func TestTrim_RefusesDebianTextBeforeMIT(t *testing.T) {
	_, _, _, err := trim([]byte(`{"id":"DSA-2000-1","published":"2011-06-01T00:00:00Z"}`), newRelevance())
	require.ErrorContains(t, err, "before Debian's MIT licensing")
}

func TestCheckVersionsReal_RejectsAnUnnamedVersion(t *testing.T) {
	err := checkVersionsReal(map[string][]byte{"X": []byte(`{"affected":[]}`)}, nil)
	require.ErrorContains(t, err, "no recorded record names")
}
