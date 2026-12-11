package graphstore

// ─── COPY-based parallel bulk load ──────────────────────────────────────────────
//
// ladybugLoader loads a fresh in-memory graph via Ladybug's parallel COPY bulk
// loader instead of per-row UNWIND…MATCH…CREATE. COPY resolves FROM/TO node
// primary keys in bulk and partitions the rel-table build across worker
// threads, making it far faster than the per-row path at scale.
//
// Preconditions COPY relies on (all satisfied here): tables are EMPTY (every
// rebuild opens a fresh :memory: DB), and every rel's FROM/TO node already
// exists. loadGraph replicates UNWIND MATCH's "skip silently when an endpoint is
// absent" semantics by pre-filtering edge rows to endpoints that were actually
// loaded under the rel's typed FROM/TO label — COPY would otherwise abort the
// whole rel table on a missing primary key.

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	ladybug "github.com/vulngraph/vulngraph/internal/graphdb/ladybug"
)

// ladybugLoader is the GraphLoader: node and rel rows are staged as one CSV per
// table and loaded with COPY.
type ladybugLoader struct {
	conn    *ladybug.Connection
	dir     string
	nodes   *nodeCSVSet
	rels    map[string]*relCSVWriter
	release func() // closes conn when the loader owns it
}

// newLadybugLoader stages COPY files for conn's empty database. threads<=0
// uses defaultLoadThreads().
func newLadybugLoader(conn *ladybug.Connection, threads int) (*ladybugLoader, error) {
	if threads <= 0 {
		threads = defaultLoadThreads()
	}
	conn.SetMaxNumThreads(uint64(threads)) //nolint:gosec // small positive bound
	dir, err := os.MkdirTemp(copyTmpDir(), "ladybug-copy-")
	if err != nil {
		return nil, fmt.Errorf("temp dir: %w", err)
	}
	return &ladybugLoader{conn: conn, dir: dir, nodes: newNodeCSVSet(dir), rels: map[string]*relCSVWriter{}}, nil
}

func (l *ladybugLoader) NodeRow(label, id string, vals []any) error {
	return l.nodes.write(label, id, vals)
}

// CommitNodes closes the node CSVs and COPYs them, in first-seen label order.
func (l *ladybugLoader) CommitNodes() error {
	if err := l.nodes.close(); err != nil {
		return fmt.Errorf("write nodes: %w", err)
	}
	for _, label := range l.nodes.labels {
		if err := copyFrom(l.conn, label, l.nodes.files[label].path); err != nil {
			return fmt.Errorf("COPY %s: %w", label, err)
		}
	}
	return nil
}

func (l *ladybugLoader) SeedSentinels(internetScore, secretScore uint8) error {
	return seedSentinels(l.conn, internetScore, secretScore)
}

func (l *ladybugLoader) RelRow(relTable, src, dst string, props []any) error {
	rw, err := l.relWriter(relTable)
	if err != nil {
		return err
	}
	rw.rec[0], rw.rec[1] = src, dst
	for j, v := range props {
		rw.rec[2+j] = formatCSVValue(v)
	}
	return rw.w.Write(rw.rec)
}

// relWriter returns the writer for a rel table, creating the file and header on
// first use, so a rel table with no loading rows never produces a file to COPY.
func (l *ladybugLoader) relWriter(relTable string) (*relCSVWriter, error) {
	if rw, ok := l.rels[relTable]; ok {
		return rw, nil
	}
	path := filepath.Join(l.dir, "rel_"+relTable+".csv")
	f, err := os.Create(path) //nolint:gosec // path is built from a temp dir and a rel table name
	if err != nil {
		return nil, err
	}
	w := csv.NewWriter(f)
	w.Comma = '|' // pipe delimiter avoids Ladybug's quoted-comma parser bug
	header := append([]string{"from", "to"}, propCols(ladybugRelSpec[relTable].prop)...)
	if err := w.Write(header); err != nil {
		_ = f.Close()
		return nil, err
	}
	rw := &relCSVWriter{f: f, w: w, path: path, rec: make([]string, len(header))}
	l.rels[relTable] = rw
	return rw, nil
}

// Finish closes the rel CSVs, COPYs them, and counts the node tables.
func (l *ladybugLoader) Finish() (map[string]int64, error) {
	// Must close before COPY: COPY reads each file by path.
	if err := l.closeRels(); err != nil {
		return nil, fmt.Errorf("close rel csvs: %w", err)
	}
	for relTable, rw := range l.rels {
		if err := copyFrom(l.conn, relTable, rw.path); err != nil {
			return nil, fmt.Errorf("COPY %s: %w", relTable, err)
		}
	}
	return countNodeTables(l.conn)
}

// closeRels flushes and closes every rel writer. It returns the first error but
// always attempts every close, so a mid-set failure cannot leak file
// descriptors for the rest of the rebuild.
func (l *ladybugLoader) closeRels() error {
	var firstErr error
	for _, rw := range l.rels {
		if rw.closed {
			continue
		}
		rw.closed = true
		rw.w.Flush()
		if err := rw.w.Error(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := rw.f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close releases the staging files (best-effort: they are transient) and the
// write connection when the loader owns it.
func (l *ladybugLoader) Close() {
	_ = l.nodes.close()
	_ = l.closeRels()
	_ = os.RemoveAll(l.dir)
	if l.release != nil {
		l.release()
	}
}

// relCSVWriter is one rel table's open COPY staging file.
type relCSVWriter struct {
	f      *os.File
	w      *csv.Writer
	rec    []string
	path   string
	closed bool
}

// copyFrom issues a COPY <table> FROM "<path>" on the connection.
//
// PARALLEL=FALSE is required: Ladybug's parallel CSV reader does NOT correctly
// honor RFC-4180 quoting at scale — it splits quoted fields containing the
// delimiter across columns and rejects quoted newlines, both of which corrupt
// or abort the load. The serial reader parses quotes/commas/newlines
// correctly and still does the bulk CSR rel build, so it stays far faster
// than per-row UNWIND…MATCH…CREATE.
func copyFrom(conn *ladybug.Connection, table, path string) error {
	// Pipe delimiter: Ladybug's CSV reader (parallel and serial) does not honour
	// RFC-4180 quoting when the delimiter appears inside a quoted field — a
	// name containing a comma causes column-shift or abort with comma as
	// delimiter. Pipes never appear in AWS ARNs, resource names, IPs, k8s
	// names, or package identifiers, so DELIM='|' sidesteps the parser bug
	// without altering any stored values.
	res, err := conn.Query(fmt.Sprintf(`COPY %s FROM "%s" (HEADER=true, PARALLEL=false, DELIM='|')`, quoteLabel(table), csvQueryPath(path)))
	if err != nil {
		return err
	}
	res.Close()
	return nil
}

// nodeCSVFile is one label's open COPY staging file.
type nodeCSVFile struct {
	path string
	f    *os.File
	w    *csv.Writer
	rec  []string // reused record buffer, sized to the label's column count
	rows int
	// closed makes close idempotent: CommitNodes closes before COPY, and the
	// loader's Close closes again on every path.
	closed bool
}

// nodeCSVSet writes node rows to one RFC-4180 CSV per label as they are produced,
// opening each file on its first row. Streaming is the point: the row set is
// never held in memory, so peak heap during a rebuild is the asset slice alone
// rather than the asset slice plus a full second copy of every node.
type nodeCSVSet struct {
	dir    string
	files  map[string]*nodeCSVFile
	labels []string // first-seen order, so COPY order is deterministic
}

func newNodeCSVSet(dir string) *nodeCSVSet {
	return &nodeCSVSet{dir: dir, files: map[string]*nodeCSVFile{}}
}

// write appends one row; vals must be in nodeCSVCols[label] order. It matches the
// emit signature streamNodeRows calls, and must not retain vals.
func (s *nodeCSVSet) write(label, _ string, vals []any) error {
	e := s.files[label]
	if e == nil {
		cols := nodeCSVCols[label]
		path := filepath.Join(s.dir, "node_"+label+".csv")
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		w := csv.NewWriter(f)
		w.Comma = '|' // pipe delimiter avoids Ladybug's quoted-comma parser bug
		if err := w.Write(cols); err != nil {
			_ = f.Close()
			return err
		}
		e = &nodeCSVFile{path: path, f: f, w: w, rec: make([]string, len(cols))}
		s.files[label] = e
		s.labels = append(s.labels, label)
	}
	if len(vals) != len(e.rec) {
		return fmt.Errorf("node %s: got %d values for %d columns", label, len(vals), len(e.rec))
	}
	for i, v := range vals {
		e.rec[i] = formatCSVValue(v)
	}
	if err := e.w.Write(e.rec); err != nil {
		return err
	}
	e.rows++
	return nil
}

// close flushes and closes every open file, returning the first error. A
// flush-on-close failure must not be swallowed, or COPY would read a truncated
// file.
func (s *nodeCSVSet) close() error {
	var firstErr error
	for _, label := range s.labels {
		e := s.files[label]
		if e.closed {
			continue
		}
		e.closed = true
		e.w.Flush()
		if err := e.w.Error(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := e.f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// writeRelCSV writes rel rows whose FROM/TO endpoints both exist under the label
// the rel declares. Header is from,to,<prop cols>.
//
// nodeLabel is the id→label index of everything loaded into Ladybug, and answers
// both questions at once. A row whose endpoint carries a label other than the one
// the rel declares is a label mismatch — the rel table and the producer disagree
// about what the node is, and Ladybug drops the row with no error. A row whose
// endpoint is in nodeLabel not at all is simply dangling (a cross-account root
// principal, a resource outside the inventory) and is expected. Reporting the two
// as one number is what made the drop alarm fire on every build and therefore
// mean nothing.
//
// KNOWN LIMIT of that split — it can only see nodes that survived
// filterLadybugAssets. nodeLabel is built from the pruned asset set, so an endpoint
// that is BOTH mislabelled and pruned reads as endpointAbsent: the outcome
// operators are told not to alert on. A type that would otherwise hit this gap
// needs an entry in retentionEdgeTypes to stay visible as a mismatch instead.
//
// Not fixable here (the pre-prune type map is gone by this point) and deliberately
// not papered over, because the per-edge-type parity gauge covers it from the
// other side: a type whose rows all vanish reads as loaded=0 with fetched>0
// whichever bucket the drops land in. Anyone adding a type to retentionEdgeTypes
// is also tightening this detector.
func writeRelCSV(path string, spec relEndpoints, rr relRows, nodeLabel map[string]string, verifiedExpired map[string]bool) (stats relLoadStats, err error) {
	stats.byType = map[string]edgeTypeLoad{}
	record := func(i int, f func(*edgeTypeLoad)) {
		et := ""
		if i < len(rr.edgeTypes) {
			et = rr.edgeTypes[i]
		}
		l := stats.byType[et]
		f(&l)
		stats.byType[et] = l
	}

	f, err := os.Create(path)
	if err != nil {
		return stats, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	w := csv.NewWriter(f)
	w.Comma = '|' // pipe delimiter avoids Ladybug's quoted-comma parser bug
	header := append([]string{"from", "to"}, propCols(spec.prop)...)
	if err = w.Write(header); err != nil {
		return stats, err
	}
	rec := make([]string, len(header))
	for i, r := range rr.rows {
		src, _ := r["src"].(string)
		dst, _ := r["dst"].(string)
		if out := classifyRelEndpoints(spec, src, dst, verifiedExpired, nodeLabel); out != relRowLoads {
			switch out {
			case relRowLabelMismatch:
				stats.labelMismatch++
				record(i, func(l *edgeTypeLoad) { l.labelMismatch++ })
			case relRowEndpointExpired:
				stats.endpointExpired++
				record(i, func(l *edgeTypeLoad) { l.endpointExpired++ })
			default: // relRowEndpointAbsent
				stats.endpointAbsent++
				record(i, func(l *edgeTypeLoad) { l.endpointAbsent++ })
			}
			continue
		}
		rec[0], rec[1] = src, dst
		for j, p := range spec.prop {
			rec[2+j] = formatCSVValue(r[p.rowKey])
		}
		if err = w.Write(rec); err != nil {
			return stats, err
		}
		stats.written++
		record(i, func(l *edgeTypeLoad) { l.loaded++ })
	}
	w.Flush()
	return stats, w.Error()
}

func propCols(props []relProp) []string {
	cols := make([]string, len(props))
	for i, p := range props {
		cols[i] = p.col
	}
	return cols
}

// csvSanitizer strips characters that would break the pipe-delimited COPY files.
// Pipe is the field delimiter, so a literal | in a value would desync the column
// parser. Newlines/CRs are stripped for completeness (Ladybug rejects them even in
// serial mode). None of these characters are meaningful in node names or edge
// properties — replacing with a space is lossless for graph traversal.
var csvSanitizer = strings.NewReplacer("|", " ", "\r\n", " ", "\r", " ", "\n", " ")

// formatCSVValue renders a row value for CSV. Numeric columns always carry a
// value (defaults are set during row building); strings may be empty.
func formatCSVValue(v any) string {
	switch n := v.(type) {
	case nil:
		return ""
	case string:
		return csvSanitizer.Replace(n)
	case int:
		return strconv.FormatInt(int64(n), 10)
	case int32:
		return strconv.FormatInt(int64(n), 10)
	case int64:
		return strconv.FormatInt(n, 10)
	case float64:
		return strconv.FormatFloat(n, 'g', -1, 64)
	case bool:
		if n {
			return "1"
		}
		return "0"
	default:
		return fmt.Sprintf("%v", n)
	}
}

// copyMinShmFreeBytes is the free-space floor on /dev/shm below which COPY
// staging falls back to the (disk-backed) OS temp dir. A container's default
// /dev/shm can be far smaller than the transient rel CSVs for a large graph;
// writing them to an undersized tmpfs fails with ENOSPC and wedges every
// rebuild in a retry loop. Requiring real headroom keeps the fast tmpfs path
// where /dev/shm is generously sized and falls back to disk (slower, but
// correct) where it is not.
const copyMinShmFreeBytes = 512 << 20 // 512 MiB

// copyTmpDir chooses the staging dir for the transient COPY CSVs. LADYBUG_COPY_TMPDIR
// overrides everything. Otherwise it prefers /dev/shm (tmpfs — the serialize→COPY
// round-trip never touches disk) ONLY when it exists and has enough free space;
// an undersized /dev/shm falls back to the OS temp dir so a rebuild can never
// wedge on ENOSPC.
func copyTmpDir() string {
	if d := os.Getenv("LADYBUG_COPY_TMPDIR"); d != "" {
		return d
	}
	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() && shmHasHeadroom("/dev/shm") {
		return "/dev/shm"
	}
	return os.TempDir()
}

// shmHasHeadroom reports whether path has at least copyMinShmFreeBytes available.
// A statfs failure is treated as "no headroom" (fail-safe → use disk).
func shmHasHeadroom(path string) bool {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return false
	}
	return st.Bavail*uint64(st.Bsize) >= copyMinShmFreeBytes //nolint:gosec // Bsize is a small positive block size
}

// csvQueryPath normalizes a path for embedding in a COPY query string.
func csvQueryPath(p string) string { return p }

// countNodeTables reads the row count of every node table the loader writes,
// from the engine itself, so sentinel rows and dedup are counted as stored.
func countNodeTables(conn *ladybug.Connection) (map[string]int64, error) {
	labels := make([]string, 0, len(nodeUnwindQ))
	for label := range nodeUnwindQ {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	rows := make(map[string]int64, len(labels))
	for _, label := range labels {
		res, err := ladybugQuerier{conn}.Query(fmt.Sprintf("MATCH (n:`%s`) RETURN count(n) AS c", label), nil)
		if err != nil {
			return nil, fmt.Errorf("countNodeTables %s: %w", label, err)
		}
		n, err := scanCount(res)
		res.Close()
		if err != nil {
			return nil, fmt.Errorf("countNodeTables %s: %w", label, err)
		}
		rows[label] = n
	}
	return rows, nil
}
