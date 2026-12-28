package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/invariants/corpus"
)

// kept is every field osv.ParseVuln reads, by path. Everything else is
// removed from a recorded document.
var kept = map[string][]string{
	"":                              {"id", "withdrawn", "aliases", "upstream", "summary", "details", "severity", "database_specific", "affected"},
	"severity[]":                    {"type", "score"},
	"database_specific":             {"severity"},
	"affected[]":                    {"package", "ranges", "versions", "ecosystem_specific"},
	"affected[].package":            {"ecosystem", "name"},
	"affected[].ranges[]":           {"type", "events"},
	"affected[].ranges[].events[]":  {"introduced", "fixed", "last_affected", "limit"},
	"affected[].ecosystem_specific": {"urgency"},
}

func keptFields() []string {
	var out []string
	for path, keys := range kept {
		for _, k := range keys {
			out = append(out, strings.TrimPrefix(path+"."+k, "."))
		}
	}
	sort.Strings(out)
	return out
}

const debianMITSince = "2012-01-25"

type object = map[string]json.RawMessage

// trimmer removes unkept fields, noting each removed path.
type trimmer struct{ removed map[string]bool }

func (t *trimmer) object(path string, raw json.RawMessage) (object, error) {
	var o object
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for k := range o {
		if !slices.Contains(kept[path], k) {
			t.removed[strings.TrimPrefix(path+"."+k, ".")] = true
			delete(o, k)
		}
	}
	return o, nil
}

func (t *trimmer) array(path string, raw json.RawMessage) ([]object, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	out := make([]object, 0, len(items))
	for _, it := range items {
		o, err := t.object(path, it)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

func set(o object, k string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	o[k] = raw
	return nil
}

// relevance says which affected[] entries a recorded answer can read: every
// entry naming a recorded package (any release: fixes, ratings and the rpm
// re-check read them by name), and any entry of a recorded release that
// enumerates a recorded version (osv.ShippedUnder reads those).
type relevance struct {
	names    map[string]bool
	versions map[string]map[string]bool // ecosystem → versions
}

func newRelevance() relevance {
	r := relevance{names: map[string]bool{}, versions: map[string]map[string]bool{}}
	for _, p := range plan {
		r.names[p.Name] = true
		if r.versions[p.Ecosystem] == nil {
			r.versions[p.Ecosystem] = map[string]bool{}
		}
		for _, v := range p.Versions {
			r.versions[p.Ecosystem][v] = true
		}
	}
	return r
}

func (r relevance) keep(entry object) bool {
	var pkg struct{ Ecosystem, Name string }
	_ = json.Unmarshal(entry["package"], &pkg)
	if r.names[pkg.Name] {
		return true
	}
	var versions []string
	_ = json.Unmarshal(entry["versions"], &versions)
	for _, v := range versions {
		if r.versions[pkg.Ecosystem][v] {
			return true
		}
	}
	return false
}

// trim reduces one document to the kept fields and relevant entries.
func trim(raw []byte, rel relevance) (doc []byte, modified string, removed []string, err error) {
	t := &trimmer{removed: map[string]bool{}}
	var head struct {
		ID        string `json:"id"`
		Modified  string `json:"modified"`
		Published string `json:"published"`
	}
	_ = json.Unmarshal(raw, &head)
	// debian.org text published before 2012-01-25 is under the Open
	// Publication License, not MIT (https://www.debian.org/license); the
	// advisories Debian wrote (DSA, DLA, DTSA) are kept only after it.
	if p := corpus.IDPrefix(head.ID); (p == "DSA" || p == "DLA" || p == "DTSA") && head.Published < debianMITSince {
		return nil, "", nil, fmt.Errorf("%s was published %q, before Debian's MIT licensing", head.ID, head.Published)
	}
	top, err := t.object("", raw)
	if err != nil {
		return nil, "", nil, err
	}
	if s, ok := top["severity"]; ok {
		items, err := t.array("severity[]", s)
		if err != nil {
			return nil, "", nil, err
		}
		if err := set(top, "severity", items); err != nil {
			return nil, "", nil, err
		}
	}
	if s, ok := top["database_specific"]; ok {
		ds, err := t.object("database_specific", s)
		if err != nil {
			return nil, "", nil, err
		}
		if len(ds) == 0 {
			delete(top, "database_specific")
		} else if err := set(top, "database_specific", ds); err != nil {
			return nil, "", nil, err
		}
	}
	var note string
	if a, ok := top["affected"]; ok {
		entries, err := t.array("affected[]", a)
		if err != nil {
			return nil, "", nil, err
		}
		var keptEntries []object
		for _, e := range entries {
			if err := trimEntry(t, e); err != nil {
				return nil, "", nil, err
			}
			if rel.keep(e) {
				keptEntries = append(keptEntries, e)
			}
		}
		// A record listing entries never reads as one listing none.
		if len(keptEntries) == 0 && len(entries) > 0 {
			keptEntries = entries[:1]
		}
		if len(keptEntries) < len(entries) {
			note = fmt.Sprintf("affected[]: kept %d of %d entries", len(keptEntries), len(entries))
		}
		if err := set(top, "affected", keptEntries); err != nil {
			return nil, "", nil, err
		}
	}
	for p := range t.removed {
		removed = append(removed, p)
	}
	sort.Strings(removed)
	if note != "" {
		removed = append(removed, note)
	}
	doc, err = json.Marshal(top)
	return doc, head.Modified, removed, err
}

func trimEntry(t *trimmer, e object) error {
	if p, ok := e["package"]; ok {
		o, err := t.object("affected[].package", p)
		if err != nil {
			return err
		}
		if err := set(e, "package", o); err != nil {
			return err
		}
	}
	if es, ok := e["ecosystem_specific"]; ok {
		o, err := t.object("affected[].ecosystem_specific", es)
		if err != nil {
			return err
		}
		if len(o) == 0 {
			delete(e, "ecosystem_specific")
		} else if err := set(e, "ecosystem_specific", o); err != nil {
			return err
		}
	}
	if rs, ok := e["ranges"]; ok {
		ranges, err := t.array("affected[].ranges[]", rs)
		if err != nil {
			return err
		}
		for _, r := range ranges {
			if ev, ok := r["events"]; ok {
				events, err := t.array("affected[].ranges[].events[]", ev)
				if err != nil {
					return err
				}
				if err := set(r, "events", events); err != nil {
					return err
				}
			}
		}
		if err := set(e, "ranges", ranges); err != nil {
			return err
		}
	}
	return nil
}

// trimAll trims every document and builds the manifest. Each recorded
// answer must read the same through osv's parser before and after.
func trimAll(docs map[string][]byte, ids []string, versioned []corpus.Query, recorded string) (map[string][]byte, corpus.Manifest, error) {
	rel := newRelevance()
	m := corpus.Manifest{
		Recorded: recorded, Recorder: "cmd/osv-corpus-record", KeptFields: keptFields(),
		Sources: map[string]corpus.Source{}, Excluded: corpus.ExcludedSources,
	}
	out := make(map[string][]byte, len(ids))
	for _, id := range ids {
		doc, modified, removed, err := trim(docs[id], rel)
		if err != nil {
			return nil, m, fmt.Errorf("trimAll: %s: %w", id, err)
		}
		src, _ := corpus.SourceFor(id)
		m.Sources[src.Key] = src
		m.Records = append(m.Records, corpus.Record{
			ID: id, Source: src.Key, License: src.License, Recorded: recorded,
			Modified: modified, URL: corpus.RecordURL(id), Trimmed: removed,
		})
		out[id] = doc
	}
	if err := sameAnswers(docs, out, versioned); err != nil {
		return nil, m, fmt.Errorf("trimAll: %w", err)
	}
	return out, m, nil
}

// sameAnswers compares, for every recorded package and each advisory its
// answer names, what osv reads from the original and the trimmed record.
func sameAnswers(orig, trimmed map[string][]byte, versioned []corpus.Query) error {
	for _, q := range versioned {
		p := osv.Package{Ecosystem: inventoryEcosystem(q), Name: q.Name, Version: q.Version}
		for _, id := range q.IDs {
			a, err := readAnswer(orig[id], p)
			if err != nil {
				return err
			}
			b, err := readAnswer(trimmed[id], p)
			if err != nil {
				return err
			}
			if a != b {
				return fmt.Errorf("sameAnswers: %s reads differently for %v once trimmed:\n%s\n%s", id, p, a, b)
			}
		}
	}
	return nil
}

func readAnswer(doc []byte, p osv.Package) (string, error) {
	v, err := osv.ParseVuln(bytes.NewReader(doc))
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s|%v|%v|%q|%q|%s|%v|%s|%d", v.ID, v.Aliases, v.Upstream, v.Summary, v.Details, v.Severity,
		v.Disputed, v.FixedVersion(p), len(osv.ShippedUnder(p, []osv.Vuln{v})))
	for _, h := range osv.Hits(p, []osv.Vuln{v}) {
		fmt.Fprintf(&b, "|%s %s %s %s %v %s %v %v %s", h.CheckID, h.Severity, h.RecordSeverity, h.DistroRating,
			h.Disputed, h.DataNotice, h.Advisories, h.RelatedCVEs, h.FixedVersion(p))
	}
	return b.String(), nil
}

func inventoryEcosystem(q corpus.Query) string {
	for _, p := range plan {
		if p.Wire == q.Ecosystem && p.Name == q.Name {
			return p.Ecosystem
		}
	}
	return q.Ecosystem
}

// checkVersionsReal fails on a planned version no record read names: a
// made-up version would record a real answer to a question no host asks.
func checkVersionsReal(docs, evidence map[string][]byte) error {
	named := map[string]map[string]bool{}
	all := make([][]byte, 0, len(docs)+len(evidence))
	for _, raw := range docs {
		all = append(all, raw)
	}
	for _, raw := range evidence {
		all = append(all, raw)
	}
	for _, raw := range all {
		var doc struct {
			Affected []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Versions []string `json:"versions"`
				Ranges   []struct {
					Events []map[string]string `json:"events"`
				} `json:"ranges"`
			} `json:"affected"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("checkVersionsReal: %w", err)
		}
		for _, a := range doc.Affected {
			if named[a.Package.Name] == nil {
				named[a.Package.Name] = map[string]bool{}
			}
			for _, v := range a.Versions {
				named[a.Package.Name][strings.TrimPrefix(v, "0:")] = true
			}
			for _, r := range a.Ranges {
				for _, e := range r.Events {
					for _, v := range e {
						named[a.Package.Name][strings.TrimPrefix(v, "0:")] = true
					}
				}
			}
		}
	}
	var missing []string
	for _, p := range plan {
		for _, v := range p.Versions {
			if !named[p.Name][v] {
				missing = append(missing, p.Ecosystem+" "+p.Name+" "+v)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("checkVersionsReal: no recorded record names %s", strings.Join(missing, ", "))
	}
	return nil
}

// write replaces the recording in dir: gzipped JSONL in a fixed order, so a
// re-recording of unchanged data is byte-identical.
func write(dir string, queries []corpus.Query, ids []string, docs map[string][]byte, m corpus.Manifest) error {
	var qbuf, vbuf bytes.Buffer
	qz, vz := gzip.NewWriter(&qbuf), gzip.NewWriter(&vbuf)
	for _, q := range queries {
		line, err := json.Marshal(q)
		if err != nil {
			return err
		}
		_, _ = qz.Write(append(line, '\n'))
	}
	for _, id := range ids {
		_, _ = vz.Write(append(docs[id], '\n'))
	}
	if err := qz.Close(); err != nil {
		return err
	}
	if err := vz.Close(); err != nil {
		return err
	}
	manifest, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		corpus.QueriesFile: qbuf.Bytes(), corpus.VulnsFile: vbuf.Bytes(), corpus.ManifestFile: append(manifest, '\n'),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return fmt.Errorf("write: %w", err)
		}
	}
	return nil
}
