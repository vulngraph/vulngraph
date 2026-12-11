package iac

import (
	"sort"
	"strconv"
)

// Byte-level caps applied to a repository's Terraform before any of it is
// parsed. The HCL parser recurses once per nesting level and cannot be
// interrupted, so input nested past maxNesting can exhaust the stack — a fatal
// error no recover catches — and the parsed syntax tree costs about a hundred
// times its source in memory, so a repository's files are capped at
// maxRepoTerraformBytes in all, which keeps a scan inside the sandbox's
// memory limit. The sandbox (package sandbox) bounds what
// these do not.
const (
	maxRepoTerraformBytes = 4 << 20
	maxNesting            = 256
)

// Preflight returns the files that may be parsed, and a reason for each it
// left out: the files past the repository's byte cap (in name order) and
// any nested deeper than maxNesting. A left-out file is unread, so the scan
// is partial and nothing it might have raised closes.
func Preflight(files map[string]string) (kept map[string]string, gaps map[string]string) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	kept, gaps = map[string]string{}, map[string]string{}
	total := 0
	for _, name := range names {
		content := files[name]
		if total+len(content) > maxRepoTerraformBytes {
			gaps[name] = "the repository's Terraform exceeds " + strconv.Itoa(maxRepoTerraformBytes>>20) + " MiB"
			continue
		}
		if nestingDepth(content) > maxNesting {
			gaps[name] = "nested more than " + strconv.Itoa(maxNesting) + " levels deep"
			continue
		}
		total += len(content)
		kept[name] = content
	}
	return kept, gaps
}

// nestingDepth over-estimates how deeply content nests: every (, [ and {
// counts (a block, an object, a "${" interpolation), wherever it appears,
// and so does a run of unary - or ! operators, each of which the parser
// recurses into.
func nestingDepth(content string) int {
	depth, deepest, run := 0, 0, 0
	for i := 0; i < len(content); i++ {
		switch c := content[i]; c {
		case '(', '[', '{':
			depth++
			deepest = max(deepest, depth)
			run = 0
		case ')', ']', '}':
			depth = max(depth-1, 0)
			run = 0
		case '-', '!':
			run++
			deepest = max(deepest, depth+run)
		case ' ', '\t', '\r', '\n':
		default:
			run = 0
		}
	}
	return deepest
}
