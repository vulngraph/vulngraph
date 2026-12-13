// Package contentscan looks inside the files of an image for provider
// secrets and, when an offline list is configured, files whose SHA-256 is a
// known malware hash. It never keeps a secret's value: a hit carries the rule,
// the path, the line and a fingerprint (a truncated SHA-256 of the value).
//
// Everything it reads is untrusted, so every read is bounded: bytes per file,
// bytes and files per image, hits kept, and a deadline. A scan that reaches
// any of those bounds is incomplete, and an incomplete scan can show a secret
// is there, never that the image holds none.
package contentscan

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/scanner/yarasubset"
)

// Limits bounds one image's scan. A zero field takes its default.
type Limits struct {
	// MaxFileBytes: larger files are not searched for secrets.
	MaxFileBytes int64
	// MaxTotalBytes: bytes searched for secrets across the image.
	MaxTotalBytes int64
	// MaxFiles: files examined across the image.
	MaxFiles int
	// MaxHits: hits kept; one more makes the scan incomplete.
	MaxHits int
	// MaxHashFileBytes: larger files are not hashed for the malware list.
	MaxHashFileBytes int64
	// MaxHashTotalBytes: bytes hashed across the image.
	MaxHashTotalBytes int64
	// MaxRuleFileBytes: larger files are not matched against the rule file.
	MaxRuleFileBytes int64
	// MaxRuleTotalBytes: bytes matched against the rule file across the image.
	MaxRuleTotalBytes int64
	// Deadline: wall time for the image's scan.
	Deadline time.Duration
}

// Defaults for a zero Limits field.
const (
	DefaultMaxFileBytes      = 1 << 20
	DefaultMaxTotalBytes     = 1 << 30
	DefaultMaxFiles          = 100_000
	DefaultMaxHits           = 200
	DefaultMaxHashFileBytes  = 64 << 20
	DefaultMaxHashTotalBytes = 1 << 30
	DefaultMaxRuleFileBytes  = 16 << 20
	DefaultMaxRuleTotalBytes = 1 << 30
	DefaultDeadline          = 2 * time.Minute
)

func (l Limits) withDefaults() Limits {
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = DefaultMaxFileBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultMaxFiles
	}
	if l.MaxHits <= 0 {
		l.MaxHits = DefaultMaxHits
	}
	if l.MaxHashFileBytes <= 0 {
		l.MaxHashFileBytes = DefaultMaxHashFileBytes
	}
	if l.MaxHashTotalBytes <= 0 {
		l.MaxHashTotalBytes = DefaultMaxHashTotalBytes
	}
	if l.MaxRuleFileBytes <= 0 {
		l.MaxRuleFileBytes = DefaultMaxRuleFileBytes
	}
	if l.MaxRuleTotalBytes <= 0 {
		l.MaxRuleTotalBytes = DefaultMaxRuleTotalBytes
	}
	if l.Deadline <= 0 {
		l.Deadline = DefaultDeadline
	}
	return l
}

// Hit kinds.
const (
	KindSecret  = "secret"
	KindMalware = "malware"
)

// Hit is one secret or known-malware file. It never holds the secret.
type Hit struct {
	Kind  string
	Rule  string
	Title string
	Path  string
	// Line is the 1-based line of a secret, 0 for a malware hash.
	Line int
	// Fingerprint is the first 16 hex characters of the SHA-256 of the secret
	// value (or the file's full SHA-256 for malware): enough to tell two
	// hits apart and to match a known leaked value, not to recover it.
	Fingerprint string
	// Removed is a file a newer layer deletes or replaces: the running
	// container does not see it, but the older layer still holds it, so
	// anyone who pulls the image can read it.
	Removed bool
}

// Result is one image's scan.
type Result struct {
	Hits []Hit
	// Complete is false when a bound stopped the scan or a file could not be
	// read; Reason says which.
	Complete bool
	Reason   string
	Files    int
	Bytes    int64
	// MalwareListed is whether a malware hash list or rule file was in use.
	MalwareListed bool
}

// Scanner holds the rules and the optional malware list. Safe for concurrent
// use; each image gets its own Session.
type Scanner struct {
	lim     Limits
	malware map[[32]byte]string
	// malwareGap is why a configured malware list is not in use, "" when it
	// is or none was configured. Every scan is then incomplete with it.
	malwareGap string
	// rules is the optional rule file (a YARA subset); a match is a malware hit.
	rules *yarasubset.RuleSet
}

// WithRules attaches rules to match every file against. Nil or empty is none.
func (s *Scanner) WithRules(r *yarasubset.RuleSet) *Scanner {
	if r.Len() > 0 {
		s.rules = r
	}
	return s
}

// WithRulesUnavailable records that a configured rule file could not be used:
// every scan is then incomplete for that reason, as for the hash list.
func (s *Scanner) WithRulesUnavailable(reason string) *Scanner {
	s.rules = nil
	switch {
	case s.malwareGap == "":
		s.malwareGap = reason
	case !strings.Contains(s.malwareGap, reason):
		s.malwareGap += "; " + reason
	}
	return s
}

// New builds a scanner. malware may be nil (no list).
func New(lim Limits, malware map[[32]byte]string) *Scanner {
	return &Scanner{lim: lim.withDefaults(), malware: malware}
}

// WithMalwareUnavailable records that a configured malware list could not be
// used: every image's scan is then incomplete for that reason, so no image
// reads as free of known malware when nothing was matched.
func (s *Scanner) WithMalwareUnavailable(reason string) *Scanner {
	s.malware, s.malwareGap = nil, reason
	return s
}

// maxMalwareEntries bounds the list read from disk.
const maxMalwareEntries = 10_000_000

// LoadMalwareList reads an offline list of known-malware SHA-256 hashes: one
// per line, a 64-character hex hash and an optional name after whitespace;
// blank lines and lines starting with # are skipped. Nothing is fetched. A
// malformed line fails the load, so a truncated list is never used as whole.
func LoadMalwareList(path string) (map[[32]byte]string, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("LoadMalwareList: %w", err)
	}
	defer func() { _ = f.Close() }()
	return parseMalwareList(f)
}

func parseMalwareList(r io.Reader) (map[[32]byte]string, error) {
	out := map[[32]byte]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hash, name, _ := strings.Cut(line, " ")
		if tab := strings.IndexByte(hash, '\t'); tab >= 0 {
			hash, name = hash[:tab], hash[tab+1:]
		}
		b, err := hex.DecodeString(strings.ToLower(hash))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("parseMalwareList: line %d is not a SHA-256 hash", n)
		}
		if len(out) >= maxMalwareEntries {
			return nil, fmt.Errorf("parseMalwareList: more than %d entries", maxMalwareEntries)
		}
		out[[32]byte(b)] = strings.TrimSpace(name)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("parseMalwareList: %w", err)
	}
	return out, nil
}

// Session scans one image.
//
// Live files (the merged filesystem) and removed files (what a newer layer
// deletes or replaces) spend separate budgets of the same size. Layers are
// read newest-first, so a deleted build tree in a top layer would otherwise
// spend the file, byte, hash and hit budgets before the base layers the container
// runs were reached. Removed files also get only the first half of the
// deadline. A spent removed budget makes the scan incomplete but stops only
// the removed files.
type Session struct {
	s        *Scanner
	start    time.Time // the first file's time; zero before it
	now      func() time.Time
	res      Result
	live     budget
	removed  budget
	stopped  bool
	seenHits map[string]bool
}

// budget is what one kind of file has spent.
type budget struct {
	files, hits   int
	bytes, hashed int64
	matched       int64
	spent         bool
}

// Start begins one image's scan.
func (s *Scanner) Start() *Session {
	z := &Session{s: s, now: time.Now, res: Result{Complete: true, MalwareListed: len(s.malware) > 0 || s.rules.Len() > 0},
		seenHits: map[string]bool{}}
	if s.malwareGap != "" {
		z.Incomplete(s.malwareGap)
	}
	return z
}

func (z *Session) stop(reason string) {
	z.stopped = true
	z.Incomplete(reason)
}

// Done reports whether the session stopped at a bound: further files are not
// read, so the caller can skip their bodies.
func (z *Session) Done() bool { return z.stopped }

// File examines one regular file of the merged filesystem, reading at most
// what the limits allow from r. size is the file's size from its header. A
// read error from r is returned (the walk owns that reader); the scan is then
// incomplete.
func (z *Session) File(path string, size int64, r io.Reader) error {
	return z.file(path, size, r, false)
}

// RemovedFile examines a regular file that a newer layer deletes or replaces.
// Its hits are marked Removed. A hit the merged filesystem's copy already
// produced (same rule, path and fingerprint) is not repeated.
func (z *Session) RemovedFile(path string, size int64, r io.Reader) error {
	return z.file(path, size, r, true)
}

// overBudget records a bound reached: for live files it stops the scan, for
// removed files it stops only them. Either way the scan is incomplete.
func (z *Session) overBudget(removed bool, reason string) {
	if !removed {
		z.stop(reason)
		return
	}
	z.removed.spent = true
	z.Incomplete("files a later layer deletes or replaces: " + reason)
}

func (z *Session) file(path string, size int64, r io.Reader, removed bool) error {
	b := &z.live
	if removed {
		b = &z.removed
	}
	if z.stopped || b.spent {
		return nil
	}
	lim := z.s.lim
	// The deadline runs from the first file, not from Start: the walk's own
	// registry pull and decompression are not the content scan's time.
	if z.start.IsZero() {
		z.start = z.now()
	}
	deadline := lim.Deadline
	if removed {
		deadline /= 2
	}
	if z.now().Sub(z.start) > deadline {
		z.overBudget(removed, fmt.Sprintf("the content scan ran past its %s deadline", deadline))
		return nil
	}
	if b.files >= lim.MaxFiles {
		z.overBudget(removed, fmt.Sprintf("the image has more than %d files to examine", lim.MaxFiles))
		return nil
	}
	b.files++
	z.res.Files++
	path = "/" + strings.TrimPrefix(path, "/")
	searchable := size <= lim.MaxFileBytes && !skippedPath(path)
	hashable := len(z.s.malware) > 0 && size <= lim.MaxHashFileBytes
	if searchable && b.bytes+size > lim.MaxTotalBytes {
		z.overBudget(removed, fmt.Sprintf("the image has more than %d bytes to search for secrets", lim.MaxTotalBytes))
		return nil
	}
	if hashable && b.hashed+size > lim.MaxHashTotalBytes {
		z.overBudget(removed, fmt.Sprintf("the image has more than %d bytes to hash for the malware list", lim.MaxHashTotalBytes))
		return nil
	}
	matchable := z.s.rules.Len() > 0 && size <= lim.MaxRuleFileBytes
	if matchable && b.matched+size > lim.MaxRuleTotalBytes {
		z.overBudget(removed, fmt.Sprintf("the image has more than %d bytes to match against the rules", lim.MaxRuleTotalBytes))
		return nil
	}
	if !searchable && !hashable && !matchable {
		return nil
	}
	h := sha256.New()
	var body []byte
	if searchable || matchable {
		var buf bytes.Buffer
		n, err := io.Copy(&buf, io.LimitReader(r, size))
		if err != nil {
			z.stop("a file could not be read")
			return fmt.Errorf("File %s: %w", path, err)
		}
		body = buf.Bytes()
		if searchable {
			b.bytes += n
			z.res.Bytes += n
		}
		if matchable {
			b.matched += n
		}
		h.Write(body)
	} else {
		n, err := io.Copy(h, io.LimitReader(r, size))
		if err != nil {
			z.stop("a file could not be read")
			return fmt.Errorf("File %s: %w", path, err)
		}
		b.hashed += n
	}
	if searchable || matchable {
		b.hashed += int64(len(body))
	}
	if matchable {
		for _, m := range z.s.rules.Match(body) {
			title := "Matches malware rule " + m.Rule
			if m.Description != "" {
				title += ": " + m.Description
			}
			z.add(Hit{Kind: KindMalware, Rule: "yara:" + m.Rule, Title: title, Path: path, Fingerprint: hex.EncodeToString(h.Sum(nil)), Removed: removed})
		}
	}
	if searchable {
		for _, hit := range findSecrets(path, body) {
			hit.Removed = removed
			z.add(hit)
		}
	}
	if hashable {
		sum := [32]byte(h.Sum(nil))
		if name, bad := z.s.malware[sum]; bad {
			title := "Known malware hash"
			if name != "" {
				title += ": " + name
			}
			z.add(Hit{Kind: KindMalware, Rule: "malware-sha256", Title: title, Path: path, Fingerprint: hex.EncodeToString(sum[:]), Removed: removed})
		}
	}
	return nil
}

func (z *Session) add(h Hit) {
	key := h.Rule + "\x00" + h.Path + "\x00" + h.Fingerprint
	if z.seenHits[key] {
		return
	}
	b := &z.live
	if h.Removed {
		b = &z.removed
	}
	if b.hits >= z.s.lim.MaxHits {
		z.overBudget(h.Removed, fmt.Sprintf("more than %d secret or malware hits", z.s.lim.MaxHits))
		return
	}
	b.hits++
	z.seenHits[key] = true
	z.res.Hits = append(z.res.Hits, h)
}

// Incomplete records a reason the caller's own walk did not reach every file
// (a layer it could not read).
// Every distinct reason is kept, "; "-joined, so a bound reached by removed
// files never hides one reached by live files, or the walk's own gap.
func (z *Session) Incomplete(reason string) {
	z.res.Complete = false
	switch {
	case z.res.Reason == "":
		z.res.Reason = reason
	case !strings.Contains(z.res.Reason, reason):
		z.res.Reason += "; " + reason
	}
}

// Result is the scan so far.
func (z *Session) Result() Result { return z.res }

// skippedPrefixes and skippedDirs are paths whose secrets are documentation
// or test fixtures in nearly every image: package docs, man pages, and the
// test directories language packages ship. A key there is not one a workload
// uses. The Debian ssl-cert package's self-signed "snakeoil" key is the same
// on no two machines but is a placeholder by design.
var (
	skippedPrefixes = []string{"/usr/share/doc/", "/usr/share/man/", "/usr/share/info/"}
	skippedDirs     = []string{"/test/", "/tests/", "/testdata/", "/__tests__/", "/fixtures/", "/examples/", "/spec/"}
	skippedFiles    = []string{"/etc/ssl/private/ssl-cert-snakeoil.key"}
)

func skippedPath(p string) bool {
	for _, s := range skippedPrefixes {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	for _, s := range skippedDirs {
		if strings.Contains(p, s) {
			return true
		}
	}
	for _, s := range skippedFiles {
		if p == s {
			return true
		}
	}
	return false
}

// fingerprint is the first 16 hex characters of the value's SHA-256.
func fingerprint(v []byte) string {
	sum := sha256.Sum256(v)
	return hex.EncodeToString(sum[:8])
}
