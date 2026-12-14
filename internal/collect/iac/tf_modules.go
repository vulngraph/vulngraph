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

var (
	moduleBlockRe   = regexp.MustCompile(`(?m)^\s*module\s+"([A-Za-z0-9_-]+)"\s*\{`)
	moduleSourceRe  = regexp.MustCompile(`(?m)^\s*source\s*=\s*"([^"]*)"`)
	moduleVersionRe = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]*)"`)
	sourceRefRe     = regexp.MustCompile(`[?&]ref=([^&"]+)`)
)

// IsLocalModuleSource reports whether a module source is a path inside the
// repo. Terraform requires local paths to start with ./ or ../; everything
// else (git, registry, http, s3, gcs, ...) is fetched from elsewhere.
func IsLocalModuleSource(source string) bool {
	return strings.HasPrefix(source, "./") || strings.HasPrefix(source, "../")
}

// ParseTFModuleCalls scans one .tf file for module blocks that carry a literal
// source. Only the block's own top-level arguments are read, so a `source` key
// inside a nested map is not mistaken for the module's source.
func ParseTFModuleCalls(file string, tf []byte) []ModuleCall {
	text := string(tf)
	var out []ModuleCall
	for _, loc := range moduleBlockRe.FindAllStringSubmatchIndex(text, -1) {
		body := topLevelBody(text[loc[1]:])
		sm := moduleSourceRe.FindStringSubmatch(body)
		if sm == nil {
			continue
		}
		call := ModuleCall{File: file, Name: text[loc[2]:loc[3]], Source: sm[1], Remote: !IsLocalModuleSource(sm[1])}
		if rm := sourceRefRe.FindStringSubmatch(sm[1]); rm != nil {
			call.Ref = rm[1]
		} else if vm := moduleVersionRe.FindStringSubmatch(body); vm != nil {
			call.Ref = vm[1]
		}
		out = append(out, call)
	}
	return out
}

// topLevelBody returns the text of a block, up to its closing brace, with
// everything inside nested braces, strings and comments removed.
func topLevelBody(s string) string {
	var b strings.Builder
	depth := 1
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			if depth == 1 {
				b.WriteByte(c)
			}
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
				if depth == 1 && i < len(s) {
					b.WriteByte(s[i])
				}
			}
			if depth == 1 {
				b.WriteByte('"')
			}
		case c == '#' || (c == '/' && i+1 < len(s) && s[i+1] == '/'):
			for i < len(s) && s[i] != '\n' {
				i++
			}
			if depth == 1 {
				b.WriteByte('\n')
			}
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return b.String()
			}
		case depth == 1:
			b.WriteByte(c)
		}
	}
	return b.String()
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

// Attribute resolves a state resource's module path against the repo. The
// first segment may be a call from any file, since the repo can hold several
// root modules; each later segment must be a call made from the directory the
// previous (local) call resolved to. A chain that reaches a remote module
// stops there: its inside cannot be seen, so the repo is credited as the
// deployer. A chain of local modules counts only when the last directory
// declares address. A local chain beats a remote one when both resolve.
func (m *ModuleIndex) Attribute(modulePath, address string) (ModuleAttribution, bool) {
	names, ok := ParseModulePath(modulePath)
	if !ok {
		return ModuleAttribution{}, false
	}
	var remote *ModuleAttribution
	var walk func(names []string, from func(ModuleCall) bool) bool
	walk = func(names []string, from func(ModuleCall) bool) bool {
		for _, c := range m.calls {
			if c.Name != names[0] || !from(c) {
				continue
			}
			if c.Remote {
				if remote == nil {
					remote = &ModuleAttribution{Remote: true, Source: c.Source, Ref: c.Ref}
				}
				continue
			}
			dir := path.Join(path.Dir(c.File), c.Source)
			if len(names) == 1 {
				if _, ok := m.dirs[dir][address]; ok {
					return true
				}
				continue
			}
			if walk(names[1:], func(n ModuleCall) bool { return path.Dir(n.File) == dir }) {
				return true
			}
		}
		return false
	}
	if walk(names, func(ModuleCall) bool { return true }) {
		return ModuleAttribution{}, true
	}
	if remote != nil {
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
