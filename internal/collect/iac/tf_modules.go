package iac

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// ModuleCall is one `module "NAME" { source = "..." }` block of a .tf file.
type ModuleCall struct {
	// File is the repo-relative path of the .tf file holding the block.
	File string
	Name string
	// Source is the literal `source` argument.
	Source string
	// Ref is the pinned revision: the `ref` query parameter of a git source,
	// else the `version` argument of a registry module. Empty when unpinned.
	Ref string
	// Remote is false only for a `./` or `../` source inside the repo.
	Remote bool
}

// ModuleAttribution says how a state resource inside a module is tied to the
// repo that holds the state.
type ModuleAttribution struct {
	// Remote is true when the chain passes through a module fetched from
	// outside the repo: the repo deploys it, but its code is elsewhere.
	Remote bool
	// Source and Ref name the first remote module of the chain; empty when
	// the chain is local.
	Source string
	Ref    string
}

// MaxModuleCallsPerFile bounds the module blocks read from one .tf file, so a
// hostile or generated file cannot grow a repo's stored derivation without
// limit. ParseTFModuleCalls reports when it stopped at the bound.
const MaxModuleCallsPerFile = 500

var (
	moduleHeaderRe = regexp.MustCompile(`^module\s+"([A-Za-z0-9_-]+)"\s*\{`)
	moduleAttrRe   = regexp.MustCompile(`^(source|version)\s*=\s*"([^"]*)"`)
	sourceRefRe    = regexp.MustCompile(`[?&]ref=([^&"]+)`)
	// headerWindow bounds how far a header or attribute match may look.
	headerWindow = 512
)

// IsLocalModuleSource reports whether a module source is a path inside the
// repo. Terraform requires local paths to start with ./ or ../; everything
// else (git, registry, http, s3, gcs, ...) is fetched from elsewhere.
func IsLocalModuleSource(source string) bool {
	return strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../")
}

// ParseTFModuleCalls scans one .tf file, in a single pass, for top-level
// module blocks that carry a literal source. Strings, comments (# // and
// block) and heredocs are skipped, so a module header or `source` written
// inside one is not read, and `source` and `version` count only as
// attributes of the block itself, not of a nested map. A source containing
// an interpolation is not a literal and the call is skipped. A block that
// never closes yields nothing. It stops after MaxModuleCallsPerFile calls and
// reports true.
func ParseTFModuleCalls(file string, tf []byte) (calls []ModuleCall, truncated bool) {
	s := string(tf)
	var cur *ModuleCall
	var version string
	depth := 0
	lineStart := true
	window := func(i int) string { return s[i:min(i+headerWindow, len(s))] }
	for i := 0; i < len(s); {
		c := s[i]
		switch c {
		case '\n':
			lineStart = true
			i++
			continue
		case ' ', '\t', '\r':
			i++
			continue
		}
		atStart := lineStart
		lineStart = false
		next := byte(0)
		if i+1 < len(s) {
			next = s[i+1]
		}
		switch {
		case c == '"':
			i = skipString(s, i)
		case c == '#' || (c == '/' && next == '/'):
			i = skipLine(s, i)
		case c == '/' && next == '*':
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return calls, false
			}
			i += 2 + end + 2
		case c == '<' && next == '<':
			i = skipHeredoc(s, i)
		case c == '{':
			depth++
			i++
		case c == '}':
			i++
			if depth > 0 {
				depth--
			}
			if depth == 0 && cur != nil {
				call := *cur
				cur = nil
				if call.Source == "" || strings.Contains(call.Source, "${") {
					continue
				}
				call.Remote = !IsLocalModuleSource(call.Source)
				if rm := sourceRefRe.FindStringSubmatch(call.Source); rm != nil {
					call.Ref = rm[1]
				} else {
					call.Ref = version
				}
				if len(calls) >= MaxModuleCallsPerFile {
					return calls, true
				}
				calls = append(calls, call)
			}
		case atStart && depth == 0 && c == 'm':
			if m := moduleHeaderRe.FindStringSubmatch(window(i)); m != nil {
				cur = &ModuleCall{File: file, Name: m[1]}
				version = ""
				depth = 1
				i += len(m[0])
				lineStart = true // a one-line block holds its attribute right after the brace
				continue
			}
			i++
		case atStart && depth == 1 && cur != nil && (c == 's' || c == 'v'):
			if m := moduleAttrRe.FindStringSubmatch(window(i)); m != nil {
				if m[1] == "source" {
					cur.Source = m[2]
				} else {
					version = m[2]
				}
			}
			i++
		default:
			i++
		}
	}
	return calls, false
}

// skipString returns the index after the string opening at i. HCL quoted
// strings end at the line, so an unclosed one cannot swallow the file.
func skipString(s string, i int) int {
	for i++; i < len(s) && s[i] != '\n'; i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return i
}

// skipLine returns the index of the line's newline.
func skipLine(s string, i int) int {
	if end := strings.IndexByte(s[i:], '\n'); end >= 0 {
		return i + end
	}
	return len(s)
}

// skipHeredoc returns the index after a heredoc whose `<<` is at i, or i+2
// when what follows is not a heredoc marker.
func skipHeredoc(s string, i int) int {
	j := i + 2
	if j < len(s) && s[j] == '-' {
		j++
	}
	start := j
	for j < len(s) && (s[j] == '_' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= 'a' && s[j] <= 'z' || j > start && s[j] >= '0' && s[j] <= '9') {
		j++
	}
	if j == start {
		return i + 2
	}
	marker := s[start:j]
	for ls := skipLine(s, j) + 1; ls > 0 && ls <= len(s); {
		le := skipLine(s, ls)
		if strings.TrimSpace(s[ls:le]) == marker {
			return le
		}
		ls = le + 1
	}
	return len(s)
}

// ModuleIndex attributes state resources inside modules to a repo, from the
// repo's module calls and the resources each directory declares.
type ModuleIndex struct {
	calls []ModuleCall
	dirs  map[string]map[string]struct{}
}

// NewModuleIndex takes the repo's module calls and, per directory, the
// "TYPE.NAME" addresses its .tf files declare.
func NewModuleIndex(calls []ModuleCall, declaredByDir map[string][]string) *ModuleIndex {
	idx := &ModuleIndex{calls: append([]ModuleCall(nil), calls...), dirs: make(map[string]map[string]struct{}, len(declaredByDir))}
	sort.Slice(idx.calls, func(i, j int) bool {
		if idx.calls[i].File != idx.calls[j].File {
			return idx.calls[i].File < idx.calls[j].File
		}
		return idx.calls[i].Name < idx.calls[j].Name
	})
	for dir, addrs := range declaredByDir {
		set := make(map[string]struct{}, len(addrs))
		for _, a := range addrs {
			set[a] = struct{}{}
		}
		idx.dirs[dir] = set
	}
	return idx
}

type moduleOutcome int

const (
	outcomeNone moduleOutcome = iota
	outcomeLocal
	outcomeRemote
)

// resolve follows rest from call c: a remote call ends the walk (its inside
// cannot be read), a local call continues in its directory.
func (m *ModuleIndex) resolve(c ModuleCall, rest []string, address string) (moduleOutcome, ModuleAttribution) {
	if c.Remote {
		return outcomeRemote, ModuleAttribution{Remote: true, Source: c.Source, Ref: c.Ref}
	}
	dir := path.Join(path.Dir(c.File), c.Source)
	if len(rest) == 0 {
		if _, ok := m.dirs[dir][address]; ok {
			return outcomeLocal, ModuleAttribution{}
		}
		return outcomeNone, ModuleAttribution{}
	}
	best, att := outcomeNone, ModuleAttribution{}
	for _, n := range m.calls {
		if n.Name != rest[0] || path.Dir(n.File) != dir {
			continue
		}
		o, a := m.resolve(n, rest[1:], address)
		if o == outcomeLocal {
			return o, a
		}
		if o == outcomeRemote && best == outcomeNone {
			best, att = o, a
		}
	}
	return best, att
}

// Attribute resolves a state resource's module path against the repo. The
// first segment may be a call from any file, since the repo can hold several
// root modules; each later segment must be a call made from the directory the
// previous (local) call resolved to. A chain that reaches a remote module
// stops there: its inside cannot be seen, so the repo is credited as the
// deployer. A chain of local modules counts only when the last directory
// declares address.
//
// A first segment can name different modules in different files (a remote
// source in one root, a local directory in another). State does not say which
// root it came from, so such an instance is credited as local only when every
// candidate resolves local; otherwise it gets the remote attribution if any
// candidate has one, and is dropped if none does.
func (m *ModuleIndex) Attribute(modulePath, address string) (ModuleAttribution, bool) {
	names, ok := ParseModulePath(modulePath)
	if !ok {
		return ModuleAttribution{}, false
	}
	signatures := map[string]struct{}{}
	allLocal, anyCandidate := true, false
	var remote *ModuleAttribution
	for _, c := range m.calls {
		if c.Name != names[0] {
			continue
		}
		anyCandidate = true
		sig := "R:" + c.Source
		if !c.Remote {
			sig = "L:" + path.Join(path.Dir(c.File), c.Source)
		}
		signatures[sig] = struct{}{}
		o, att := m.resolve(c, names[1:], address)
		if o != outcomeLocal {
			allLocal = false
		}
		if o == outcomeRemote && remote == nil {
			remote = &att
		}
	}
	switch {
	case !anyCandidate:
		return ModuleAttribution{}, false
	case allLocal:
		return ModuleAttribution{}, true
	case remote != nil:
		return *remote, true
	}
	return ModuleAttribution{}, false
}

// ParseModulePath splits a state module path such as
// `module.a["eu"].module.b[0]` into its module names, dropping the instance
// keys. It reports false for anything that is not a chain of module segments.
func ParseModulePath(p string) ([]string, bool) {
	var names []string
	for i := 0; i < len(p); {
		if !strings.HasPrefix(p[i:], "module.") {
			return nil, false
		}
		i += len("module.")
		start := i
		for i < len(p) && p[i] != '.' && p[i] != '[' {
			i++
		}
		if i == start {
			return nil, false
		}
		names = append(names, p[start:i])
		if i < len(p) && p[i] == '[' {
			for i++; i < len(p) && p[i] != ']'; i++ {
				if p[i] == '"' {
					for i++; i < len(p) && p[i] != '"'; i++ {
						if p[i] == '\\' {
							i++
						}
					}
				}
			}
			if i >= len(p) {
				return nil, false
			}
			i++
		}
		if i < len(p) {
			if p[i] != '.' {
				return nil, false
			}
			i++
			if i == len(p) {
				return nil, false
			}
		}
	}
	return names, len(names) > 0
}
