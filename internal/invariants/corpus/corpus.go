// Package corpus is a recording of real OSV.dev answers, replayed through
// the production OSV client without the network.
//
// The recording has two halves, both gzipped JSONL, written by
// cmd/osv-corpus-record:
//
//   - querybatch.jsonl.gz: one Query per line, OSV's own /v1/querybatch answer
//     (request key → advisory ids) for each recorded package version, so
//     OSV's version matching is preserved as OSV gave it;
//   - vulns.jsonl.gz: one /v1/vulns/{id} document per line, trimmed to the
//     fields osv.ParseVuln reads (MANIFEST.json lists what was removed).
//
// Handler serves both on OSV's routes. Anything not recorded is an error,
// never an empty answer: an unrecorded query fails its batch with a 500 and
// an unrecorded advisory is a 404, so a replay can never read a gap in the
// recording as "no advisories".
//
// A trimmed record answers only for the recorded packages: affected[]
// entries that could not change any recorded package's answer were dropped.
package corpus

import (
	"bufio"
	"compress/gzip"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// Files the recorder writes and Load reads.
const (
	QueriesFile  = "querybatch.jsonl.gz"
	VulnsFile    = "vulns.jsonl.gz"
	ManifestFile = "MANIFEST.json"
)

//go:embed querybatch.jsonl.gz vulns.jsonl.gz MANIFEST.json images
var recorded embed.FS

// Query is one recorded /v1/querybatch query and OSV's whole answer to it,
// every page drained. Ecosystem is the one sent on the wire: a Red Hat
// package is asked by the bare family ("Red Hat"), as osv.Client asks it.
// Version "" is a name-only query (osv.Client.Known), recorded to its first
// page only; FirstPageOnly says OSV had more pages that were not recorded.
type Query struct {
	Ecosystem     string   `json:"ecosystem"`
	Name          string   `json:"name"`
	Version       string   `json:"version,omitempty"`
	IDs           []string `json:"ids"`
	FirstPageOnly bool     `json:"first_page_only,omitempty"`
}

// Key is a query's identity on the wire.
type Key struct{ Ecosystem, Name, Version string }

func (q Query) Key() Key { return Key{q.Ecosystem, q.Name, q.Version} }

// Corpus is a loaded recording.
type Corpus struct {
	Manifest Manifest
	queries  map[Key]Query
	order    []Key
	vulns    map[string][]byte
}

// Load reads the recording checked in next to this package.
func Load() (*Corpus, error) {
	return LoadFS(recorded)
}

// LoadFS reads a recording from fsys (QueriesFile, VulnsFile, ManifestFile
// at its root). A recorded answer naming an advisory the recording does not
// hold is an error: the replay would answer that package incomplete.
func LoadFS(fsys fs.FS) (*Corpus, error) {
	c := &Corpus{queries: map[Key]Query{}, vulns: map[string][]byte{}}
	raw, err := fs.ReadFile(fsys, ManifestFile)
	if err != nil {
		return nil, fmt.Errorf("corpus.Load: %w", err)
	}
	if err := json.Unmarshal(raw, &c.Manifest); err != nil {
		return nil, fmt.Errorf("corpus.Load: %s: %w", ManifestFile, err)
	}
	err = readLines(fsys, QueriesFile, func(line []byte) error {
		var q Query
		if err := json.Unmarshal(line, &q); err != nil {
			return err
		}
		if _, dup := c.queries[q.Key()]; dup {
			return fmt.Errorf("query %v recorded twice", q.Key())
		}
		c.queries[q.Key()] = q
		c.order = append(c.order, q.Key())
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("corpus.Load: %w", err)
	}
	err = readLines(fsys, VulnsFile, func(line []byte) error {
		var head struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(line, &head); err != nil {
			return err
		}
		if head.ID == "" {
			return errors.New("advisory without an id")
		}
		c.vulns[head.ID] = append([]byte(nil), line...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("corpus.Load: %w", err)
	}
	for _, k := range c.order {
		q := c.queries[k]
		if q.Version == "" {
			continue // name-only answers are ids alone; Known never hydrates them
		}
		for _, id := range q.IDs {
			if _, ok := c.vulns[id]; !ok {
				return nil, fmt.Errorf("corpus.Load: %v names %s, which is not recorded", k, id)
			}
		}
	}
	return c, nil
}

func readLines(fsys fs.FS, name string, fn func([]byte) error) error {
	f, err := fsys.Open(name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 0, 1<<20), 16<<20)
	for n := 1; sc.Scan(); n++ {
		if err := fn(sc.Bytes()); err != nil {
			return fmt.Errorf("%s:%d: %w", name, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	_, err = io.Copy(io.Discard, zr)
	return err
}

// Queries lists the recorded queries in recording order.
func (c *Corpus) Queries() []Query {
	out := make([]Query, len(c.order))
	for i, k := range c.order {
		out[i] = c.queries[k]
	}
	return out
}

// Query returns the recorded answer for one wire query.
func (c *Corpus) Query(k Key) (Query, bool) {
	q, ok := c.queries[k]
	return q, ok
}

// Vuln returns one recorded advisory document as served.
func (c *Corpus) Vuln(id string) ([]byte, bool) {
	v, ok := c.vulns[id]
	return v, ok
}

// VulnIDs is the number of recorded advisory documents.
func (c *Corpus) VulnIDs() int { return len(c.vulns) }

// IDPrefix is an advisory id's source prefix: "DEBIAN-CVE-2023-1" →
// "DEBIAN-CVE", "RHSA-2024:1" → "RHSA".
func IDPrefix(id string) string {
	if rest, ok := strings.CutPrefix(id, "DEBIAN-CVE-"); ok && rest != "" {
		return "DEBIAN-CVE"
	}
	prefix, _, _ := strings.Cut(id, "-")
	return prefix
}
