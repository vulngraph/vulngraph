package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// rpm header tags pkginventory/rpmdb reads: NAME, VERSION, RELEASE, EPOCH,
// ARCH, SOURCERPM. Every other tag (descriptions, file lists, scripts,
// signatures) is dropped.
var rpmTags = map[uint32]bool{1000: true, 1001: true, 1002: true, 1003: true, 1022: true, 1044: true}

const (
	rpmTypeInt32  = 4
	rpmTypeString = 6
)

// trimRPMDB rewrites an rpmdb.sqlite to a Packages table whose headers hold
// only rpmTags. It needs the sqlite3 command-line tool.
func trimRPMDB(ctx context.Context, db []byte) ([]byte, error) {
	dir, err := os.MkdirTemp("", "rpmdb-trim-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	src, dst := filepath.Join(dir, "src.sqlite"), filepath.Join(dir, "dst.sqlite")
	if err := os.WriteFile(src, db, 0o600); err != nil {
		return nil, err
	}
	read := exec.CommandContext(ctx, "sqlite3", src, "SELECT hnum || ' ' || hex(blob) FROM Packages ORDER BY hnum")
	var stderr bytes.Buffer
	read.Stderr = &stderr
	rows, err := read.Output()
	if err != nil {
		return nil, fmt.Errorf("trimRPMDB: read: %w: %s", err, stderr.String())
	}
	var script strings.Builder
	script.WriteString("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL);\nBEGIN;\n")
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(string(rows)), "\n") {
		hnum, blobHex, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("trimRPMDB: unexpected row %q", line)
		}
		blob, err := hex.DecodeString(blobHex)
		if err != nil {
			return nil, fmt.Errorf("trimRPMDB: %w", err)
		}
		trimmed, err := trimRPMHeader(blob)
		if err != nil {
			return nil, fmt.Errorf("trimRPMDB: row %s: %w", hnum, err)
		}
		fmt.Fprintf(&script, "INSERT INTO Packages VALUES (%s, X'%s');\n", hnum, hex.EncodeToString(trimmed))
		n++
	}
	script.WriteString("COMMIT;\nVACUUM;\n")
	if n == 0 {
		return nil, errors.New("trimRPMDB: no Packages rows")
	}
	cmd := exec.CommandContext(ctx, "sqlite3", dst)
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("trimRPMDB: write: %w: %s", err, out)
	}
	return os.ReadFile(dst)
}

// trimRPMHeader rebuilds one header blob with only rpmTags, each value
// copied as stored (a NUL-terminated string or a big-endian int32).
func trimRPMHeader(blob []byte) ([]byte, error) {
	if len(blob) < 8 {
		return nil, errors.New("header shorter than its preamble")
	}
	il, dl := binary.BigEndian.Uint32(blob[0:4]), binary.BigEndian.Uint32(blob[4:8])
	start := 8 + uint64(il)*16
	if start+uint64(dl) > uint64(len(blob)) {
		return nil, errors.New("truncated header")
	}
	data := blob[start : start+uint64(dl)]
	var index, out []byte
	entries := 0
	for i := uint64(0); i < uint64(il); i++ {
		e := blob[8+i*16 : 8+(i+1)*16]
		tag, typ, off := binary.BigEndian.Uint32(e[0:4]), binary.BigEndian.Uint32(e[4:8]), binary.BigEndian.Uint32(e[8:12])
		if !rpmTags[tag] || uint64(off) >= uint64(len(data)) {
			continue
		}
		var val []byte
		switch typ {
		case rpmTypeString:
			end := bytes.IndexByte(data[off:], 0)
			if end < 0 {
				return nil, fmt.Errorf("tag %d: unterminated string", tag)
			}
			val = data[off : off+uint32(end)+1]
		case rpmTypeInt32:
			for len(out)%4 != 0 {
				out = append(out, 0)
			}
			val = data[off : off+4]
		default:
			continue
		}
		var rec [16]byte
		binary.BigEndian.PutUint32(rec[0:], tag)
		binary.BigEndian.PutUint32(rec[4:], typ)
		binary.BigEndian.PutUint32(rec[8:], uint32(len(out)))
		binary.BigEndian.PutUint32(rec[12:], 1)
		index = append(index, rec[:]...)
		out = append(out, val...)
		entries++
	}
	hdr := binary.BigEndian.AppendUint32(nil, uint32(entries))
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(out)))
	return append(append(hdr, index...), out...), nil
}
